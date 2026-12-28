# runtime-cloak

完全独立于具体项目与第三方框架名称的Windows运行时及原生DLL去特征化工具（纯Python 3.11+标准库实现，无任何第三方依赖）。

可直接将整个`tools/runtime-cloak/`目录复制到任意Windows x64桌面/自动化工程中独立使用。

## 设计原则

- **零硬编码项目名、零硬编码框架名**：工具本身不包含任何特定业务项目或第三方库名称。
- **结构化自动发现**：
  - 自动发现嵌入式Python目录中的解释器可执行文件、`python3XX.dll`、`python3.dll`、`python3XX.zip`与`python3XX._pth`并中性化重命名。
  - 自动发现原生库目录中的所有非系统`.dll`（自动排除OS/CRT运行库），按确定性规则分配等长或更短的中性文件名（支持按导出C符号名指定角色名，如`ExampleInferGetApiBase -> infer_rt.dll`）。
  - 自动扫描并修补全部`.exe`/`.dll`/`.pyd`的PE导入表、延迟加载导入表、导出表DLL名、导出转发字符串以及`.rdata`节中精确NUL结尾的动态`LoadLibrary`库名与自定义`.rdata`字符串，原地中性化PE `VS_VERSION_INFO`版本资源，剥离失效签名表并重算PE CheckSum。
  - 基于PE导入/导出拓扑自动合成带`.reloc`节的PE64导出转发代理DLL（默认`engine.dll`），宿主无需修改上游动态FFI绑定即可加载全部改名后的原生模块。
  - 自动扫描`site-packages/**/*.py`并替换指向原DLL文件名的字面量及单层/多层`.parent`的wheel本地`bin`目录回退表达式，生成无`.py`后缀的统一工作进程入口`worker.entry`。
  - 内置实机审计模式（`--verify`），实际拉起工作进程并验证UTF-8模式（`-X utf8`）、全部facade导出符号、PE `VS_VERSION_INFO`元数据、可选模块导入以及Win32 `EnumProcessModules`已加载模块名不含任何原始库名或禁用关键词。

## 快速使用

```bash
python tools/runtime-cloak/runtime_cloak.py \
  --root <staged_dir> \
  --config tools/runtime-cloak/cloak.example.json \
  --source-python python \
  --source-native libs \
  --mode=--run=my_pkg.worker:main \
  --verify
```

## 运行独立测试

```bash
python -m unittest discover -s tools/runtime-cloak -p "test_*.py" -v
```
