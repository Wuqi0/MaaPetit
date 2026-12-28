use maapetit_storage::get_exe_directory;
use std::path::PathBuf;

/// 去特征化后的 Windows 原生库目录与导出转发入口文件名。
#[cfg(windows)]
pub const CLOAKED_NATIVE_DIR: &str = "native";
#[cfg(windows)]
pub const CLOAKED_NATIVE_FACADE: &str = "dh_engine.dll";
#[cfg(windows)]
pub const CLOAKED_AGENT_BIN_DIR: &str = "bin";

#[cfg(debug_assertions)]
fn find_venv_maafw_dir(root: &std::path::Path, library: &str) -> Option<PathBuf> {
    for venv in [".venv", "venv"] {
        #[cfg(windows)]
        {
            let candidate = root.join(venv).join("Lib/site-packages/maa/bin");
            if candidate.join(library).is_file() {
                return Some(candidate);
            }
        }
        #[cfg(not(windows))]
        if let Ok(entries) = std::fs::read_dir(root.join(venv).join("lib")) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("site-packages/maa/bin");
                if candidate.join(library).is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// 获取可执行文件所在目录下的原生运行库子目录：
/// Windows 发布包优先使用去特征化目录 `native/`（含 `dh_engine.dll`），
/// 否则回退到 `maafw/`；debug 构建下继续按约定回退到 `.venv` 中的 `maa/bin`。
pub fn get_maafw_dir() -> Result<PathBuf, String> {
    let exe_dir = get_exe_directory()?;
    #[cfg(windows)]
    {
        let cloaked_dir = exe_dir.join(CLOAKED_NATIVE_DIR);
        if cloaked_dir.join(CLOAKED_NATIVE_FACADE).is_file() {
            return Ok(cloaked_dir);
        }
    }
    let default_dir = exe_dir.join("maafw");
    #[cfg(debug_assertions)]
    {
        let library = maa_library_filename();
        if !default_dir.join(library).is_file() {
            if let Some(venv_bin) = find_venv_maafw_dir(&exe_dir, library) {
                return Ok(venv_bin);
            }
        }
    }
    Ok(default_dir)
}

/// 解析具体需要加载的入口动态库文件路径（兼容去特征化代理入口与传统入口）。
pub fn resolve_native_library_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    let is_known_file = path.is_file()
        || path
            .file_name()
            .is_some_and(|name| name == maa_library_filename() || name == CLOAKED_NATIVE_FACADE);
    #[cfg(not(windows))]
    let is_known_file = path.is_file()
        || path
            .file_name()
            .is_some_and(|name| name == maa_library_filename());

    if is_known_file {
        return path;
    }

    #[cfg(windows)]
    {
        let cloaked = path.join(CLOAKED_NATIVE_FACADE);
        if cloaked.is_file() {
            return cloaked;
        }
    }
    path.join(maa_library_filename())
}

/// 获取 ADB 辅助二进制目录（优先去特征化 `native/bin`，回退 `MaaAgentBinary`）。
pub fn get_agent_binary_dir() -> Result<PathBuf, String> {
    let dir = get_maafw_dir()?;
    #[cfg(windows)]
    {
        let cloaked = dir.join(CLOAKED_AGENT_BIN_DIR);
        if cloaked.is_dir() {
            return Ok(cloaked);
        }
    }
    Ok(dir.join("MaaAgentBinary"))
}

/// MaaFramework 在当前平台的传统主动态库文件名。
pub fn maa_library_filename() -> &'static str {
    #[cfg(windows)]
    return "MaaFramework.dll";
    #[cfg(target_os = "macos")]
    return "libMaaFramework.dylib";
    #[cfg(target_os = "linux")]
    return "libMaaFramework.so";
}
