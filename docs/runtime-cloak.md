# 通用 Windows 运行环境与第三方依赖去特征化方案（`runtime_cloak`）

本文档说明`build/runtime_cloak.py`与`build/runtime-cloak.json`的设计原理与跨项目复用方式。目标是在**不改动上游第三方编译产物源码与锁文件（`Cargo.lock`/`uv.lock`）**的前提下，使已打包的Windows应用在进程名、命令行、目录结构、环境变量、日志文件名以及进程已加载模块列表（`EnumProcessModules`）中，**仅从名称无法识别底层运行环境（Python/Tauri/WebView2）与第三方框架依赖（MaaFramework/ONNX Runtime/OpenCV/FastDeploy等）**。

## 1. 模块组成

- **`build/runtime_cloak.py`**：纯Python 3.11+标准库实现，无任何第三方依赖，可直接复制到其他项目独立运行。
- **`build/runtime-cloak.json`**：声明式重命名映射配置，集中定义目录名、工作进程名、DLL映射表、动态加载字符串表、转发代理DLL及审计禁词列表。

## 2. 处理层次

1. **目录与工作进程名**
   - `python/` → `runtime/`，`maafw/` → `native/`，`maafw/MaaAgentBinary/` → `native/bin/`
   - `python.exe` → `dh-worker.exe`（并移除未使用的`pythonw.exe`）
   - `python312.zip` → `dh_stdlib.dat`，`python312._pth` → `dh_rt_001._pth`
   - 生成无`.py`后缀的统一入口`runtime/worker.entry`，消除命令行中的`-u -m maapetit.agent`与`-c "import sys..."`特征
2. **PE级DLL重命名与完整性重算**
   - 扫描`runtime/`与`native/`下的全部`.exe`/`.dll`/`.pyd`
   - 原位修补PE导入表（`IMAGE_IMPORT_DESCRIPTOR`）、延迟加载导入表（`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`）、导出表DLL名与转发字符串（`IMAGE_EXPORT_DIRECTORY`），并仅在`.rdata`节替换精确NUL结尾的动态`LoadLibrary`库名
   - 自动剥离因改名失效的Authenticode签名表并重算PE Optional Header `CheckSum`
   - 规则约束：替换名称的ASCII字节长度必须小于等于原名（不足部分以`\0`填充）
3. **PE64导出转发代理DLL（免改上游FFI绑定）**
   - 纯Python合成轻量级PE32+代理DLL（如`native/dh_engine.dll`），按优先级汇总转发核心库、工具库与客户端通信库的全部导出符号
   - 宿主仅需加载单个中性名称的代理DLL，Windows加载器自动经Export Forwarder按需加载改名后的实际模块，无需fork或修改上游FFI crate
4. **宿主运行时去特征化**
   - WebView2用户数据目录由`cache/webview_data`与`%LOCALAPPDATA%\DeskHelper\WebView2`改为`cache/ui_data`与`%LOCALAPPDATA%\DeskHelper\UIData`
   - 日志文件名去除`tauri`/`mxu`特征（`deskhelper.log`、`dh-worker-*.log`）
   - HTTP `User-Agent`去除`Tauri/<ver>`框架标识，改为`Desktop`
   - 子进程环境变量统一使用中性前缀`DH_*`，移除`MAAPETIT_*`、`MAAFW_BINARY_PATH`、`PYTHONIOENCODING`、`PYTHONUTF8`、`PI_MAAPETIT_*`（Python消费端保持向后兼容，开发环境不受影响）
   - PE元数据`FileDescription`与守护进程`[[bin]]`目标名同步中性化

## 3. 在其他项目中复用

1. 复制`build/runtime_cloak.py`与`build/runtime-cloak.json`到目标仓库的`build/`目录。
2. 按目标项目需求修改`runtime-cloak.json`中的`prefix`、`directories`、`worker`、`python_dlls`、`native_dlls`、`dynamic_load_stems`与`facade_dll`（只需保证每个新DLL名的ASCII长度≤原名）。
3. 在打包脚本（或CI流水线）完成依赖装配后调用：

```bash
python build/runtime_cloak.py --root <staged_dir> --config build/runtime-cloak.json --verify
```

`--verify`会实际拉起改名后的工作进程并调用Windows `EnumProcessModules`，校验已加载模块中不存在`audit_forbidden_tokens`所列的任何运行环境或框架关键词。
