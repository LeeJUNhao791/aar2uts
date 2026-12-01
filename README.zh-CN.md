# aar2uts

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar2uts?include_prereleases)](https://github.com/LeeJUNhao791/aar2uts/releases)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

仅使用 Python 3.11+ 标准库静态分析 Android `.aar` / `.jar` 归档（Manifest 权限与组件、JVM `.class` 公开类与回调接口、16 KB ELF `PT_LOAD` 页对齐），并生成 uni-app UTS Android 插件脚手架。

![aar2uts 静态分析与 uni-app UTS 脚手架生成流程](docs/assets/aar2uts-demo.svg)

> **仅做静态检查与初始脚手架生成**：核心 `aar2uts` 零第三方依赖、零 JDK 要求。生成的 UTS 脚手架内嵌 `@UTSJS.keepAlive` 与 `activeSubscriptionId` 过期订阅防护骨架，仍需在 HBuilderX 中打 Android 自定义调试基座并在真机验证。仓库内的测试夹具均为合成（synthetic）数据。

## 快速开始

需要 **Python 3.11+**。在仓库根目录离线运行核心命令（无需 `pip install`）：

```sh
# 静态检查 .aar 或 .jar（向 stdout 输出结构化 JSON 报告）
python -m aar2uts inspect path/to/vendor-sdk.aar

# 生成新的 uni-app UTS 插件脚手架（目标目录已存在时拒绝覆盖并退出 2）
python -m aar2uts generate path/to/vendor-sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk

# 运行完整合成单元测试套件
python -B -m unittest discover -s tests -v
```

工具先使用纯 Python `.class` 解析器；解析失败时会自动尝试 `PATH` 中的 JDK `javap`，不可用或仍失败则记录跳过该类的警告。`--javap` 还会请求对成功解析的类进行 javap 辅助检查。请检查警告和 `parser_engine` 字段；不同环境的检查覆盖范围可能不同。

## 检查内容

1. **归档与 ZIP 安全校验（`aar2uts/parser.py`）**：
   - 校验 ZIP 结构与 CRC、拦截路径穿越（zip-slip）与超限归档；`.aar` 强制要求存在 `AndroidManifest.xml`，并基于单次读取的字节快照计算 SHA-256。
2. **Manifest 解析（`aar2uts/manifest.py`）**：
   - 支持文本 `AndroidManifest.xml` 与编译后的二进制 AXML（含字符串池降级提取），提取 `package`、`minSdkVersion`、`targetSdkVersion`、`<uses-permission>` / `<uses-permission-sdk-23>`、`<service>` 与 `<receiver>` 组件。
3. **纯 Python `.class` 字节码解析与回调识别（`aar2uts/classfile.py`）**：
   - 解析 `0xCAFEBABE` 魔数、常量池（含 `Utf8`、`Class`、`NameAndType`、双槽位 `Long`/`Double`、`MethodHandle`、`InvokeDynamic`、`Module` 等）、`MethodParameters`（若编译时保留）、访问标志、公开构造方法/方法，以及回调/监听接口（`Listener`、`Callback`、`Observer`、`Handler`、`Delegate` 等）。
   - 将 JVM 类型描述符映射为 UTS / TypeScript 类型（`string`、`number`、`boolean`、`void`、`Array<T>`、`any`）。
4. **16 KB ELF `PT_LOAD` 页对齐检查（`aar2uts/elf_check.py`）**：
   - 遍历 `jni/<abi>/*.so` 的 ELF32/ELF64 程序头表，校验所有 `PT_LOAD` 段的 `p_align >= 16384`。
   - 对 64 位 ELF（`arm64-v8a`、`x86_64`、`riscv64`）中任意 `p_align < 16384` 或损坏的 ELF 标记失败（退出码 `1`）。
   - 当 `elf64_count == 0`（纯 Java/Kotlin AAR 或仅含 32 位 `.so`）时，诚实报告 `native_libs.status = "no_64bit_native_libs"`，不虚报为“已通过 16 KB 验证”。

## 退出码与 JSON 约定

| 退出码 | 输出流 | 含义 |
| --- | --- | --- |
| `0` | stdout JSON | `inspect` 通过（`pass` 或 `no_64bit_native_libs`），或 `generate` 成功创建脚手架 |
| `1` | stdout JSON | `inspect` 发现 `jni/` 下 64 位 `.so` 未满足 16 KB 对齐（`p_align < 16384`）或 ELF 无效 |
| `2` | stderr JSON | 参数错误、文件缺失/损坏、`.aar` 缺少 `AndroidManifest.xml`、非法 ZIP 路径或 `--out` 已存在 |

稳定错误码：`E_ARGUMENT`、`E_NOT_FOUND`、`E_ARCHIVE`、`E_OUTPUT_EXISTS`、`E_OUTPUT_PARENT`、`E_IO`、`E_PARSE`。完整契约见 [设计契约](docs/design/contract.md)。

`generate` 即使发现原生库对齐失败，也可创建脚手架并返回 `0`。请检查返回的 `native_libs` 与 `warnings`；生成成功不表示 SDK 检查通过。如需对齐门禁，应单独运行 `inspect`。

## 生成的 UTS 插件目录结构

`generate` 要求 `--out` 指向尚不存在的目标路径（已存在的空目录也拒绝，退出码 `2`），且其父目录必须存在：

```text
<out>/
├── package.json
├── README-generated.md
└── utssdk/
    ├── interface.uts
    └── app-android/
        ├── config.json
        ├── index.uts
        └── libs/
            └── <copied-archive>.aar
```

针对识别到的回调/监听接口与注册方法，`utssdk/app-android/index.uts` 会生成：

- `@UTSJS.keepAlive` 标注，确保长期原生回调跨异步周期保持有效。
- `activeSubscriptionId` 过期订阅防护（注册时记录 `const subscriptionId = ++activeSubscriptionId`，回调内校验 `if (subscriptionId !== activeSubscriptionId) return`，并在 `stop*` / `invalidateSubscriptionGuard()` 中递增），安全丢弃页面隐藏或取消监听后仍由原生后台线程投递的迟到回调（参考 [uniapp-uts-sdk-starter](https://github.com/LeeJUNhao791/uniapp-uts-sdk-starter)）。

## 可选只读 MCP 适配器

核心 CLI 无需任何第三方依赖。如需为 Agent 提供只读本地 MCP stdio 工具：

```sh
pip install -r requirements-mcp.txt
python server.py
```

`server.py` 采用延迟/条件导入 `mcp==2.3.0`，仅暴露一个只读工具 `aar2uts_inspect(archive_path)`（`read_only_hint=True`、`open_world_hint=False`），内部调用 `python -B -m aar2uts inspect` 并返回 `{exit_code, report}`。Agent 使用指引见 [SKILL.md](SKILL.md)。

## 适用边界与诚实声明

- **纯静态分析**：不执行 Android Gradle 构建、不合并资源或 R8 混淆规则、不通过 JNI 加载 `.so`、也不运行模拟器或真机测试。
- **类型推断边界**：未带 `-parameters` 编译的字节码不含参数名（默认生成 `arg0`、`arg1`...）；非原始类型的外部 Java 对象参数/返回值在 `interface.uts` 中映射为 `any`，需开发者按 SDK 文档完善。
- **拒绝覆盖**：`generate` 严格拒绝已存在的 `--out` 目标，避免误覆盖手工修改的 UTS 桥接代码。
- **下游必检项**：生成的 `uni_modules` 插件必须放入 HBuilderX 工程编译 Android 自定义调试基座，并在真机上完成权限申请、混淆规则和回调生命周期实测。

## 参与贡献与许可

请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CHANGELOG.md](CHANGELOG.md)。本项目基于 [MIT License](LICENSE) 开源。
