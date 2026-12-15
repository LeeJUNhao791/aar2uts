# aar2uts

生成器可选 [`--thread-safe-callbacks`](docs/thread-safe-callbacks.md)：面向 uni-app
Vue 3 Android / HBuilderX 5.07 的主线程派发模板预览；首版只支持单 void 方法、
无参数或 String 参数的普通直接接口。闭包真正执行时再检查订阅编号；同步返回值、
数组或未知签名会在创建输出前退出 2。默认生成行为保留。仍需核对 SDK 线程约定、
UTS 编译与设备运行，不能据此宣称已排除闪退。

新增 [`audit-16k <插件目录> --json`](docs/audit-16k.md)：只读检查本地 AAR 与显式解析
依赖清单中的实际字节，输出插件→AAR SHA-256→entry/ABI→原生字节 SHA-256→ELF。
这是当前状态的绝对检查：完整范围通过为 0，已知不合规为 1，缺失/不支持/损坏输入或
没有适用 ELF64 为 2；不改变旧 `upgrade` 相对比较语义。仅声明 Maven 坐标不能证明
实际依赖来源，也不代表最终 APK、RELRO 或 16KB 设备运行已验证。

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar2uts?include_prereleases)](https://github.com/LeeJUNhao791/aar2uts/releases)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

仅使用 Python 3.11+ 标准库静态分析 Android `.aar` / `.jar` 归档、生成 uni-app UTS Android 插件脚手架，并执行四维 SDK 升级兼容性审计（`aar2uts upgrade`），输出升级报告、只读 UTS 迁移补丁预览及 `droid-chaos` Scenario v1 回归草稿。

当前源码预览版为 **v0.3.0-preview.2**。变更见 [CHANGELOG.md](CHANGELOG.md)；`python -m aar2uts --version` 返回当前源码版本。

![aar2uts 15 秒终端实机演示（inspect、generate 与四维升级审计）](docs/assets/aar2uts-demo.gif)

![aar2uts 静态分析、UTS 脚手架生成与四维升级审计流程](docs/assets/aar2uts-demo.svg)

> **仅做静态检查、脚手架与只读升级预览**：核心 `aar2uts` 零第三方依赖、零 JDK 要求。生成的 UTS 脚手架与 `uts-migration.patch` 补丁预览均保留 `@UTSJS.keepAlive` 与 `activeSubscriptionId` 过期订阅防护骨架，仍需在 HBuilderX 中打 Android 自定义调试基座并在真机验证。仓库内的测试夹具均为合成（synthetic）数据。

## 快速开始

需要 **Python 3.11+**。在仓库根目录离线运行核心命令（无需 `pip install`）：

```sh
# 1. 静态检查 .aar 或 .jar（向 stdout 输出结构化 JSON 报告）
python -m aar2uts inspect path/to/vendor-sdk.aar

# 2. 生成新的 uni-app UTS 插件脚手架（目标目录已存在时拒绝覆盖并退出 2）
python -m aar2uts generate path/to/vendor-sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk

# 3. 执行四维 SDK 升级审计（old -> new），生成报告、只读 UTS 补丁与 chaos 草稿
python -m aar2uts upgrade path/to/sdk-v1.aar path/to/sdk-v2.aar --out path/to/upgrade-audit \
  --plugin-dir path/to/existing-uts-plugin

# 运行完整合成单元测试套件
python -B -m unittest discover -s tests -v
```

工具先使用纯 Python `.class` 解析器；`inspect` / `generate` 解析失败时会自动尝试 `PATH` 中的 JDK `javap`，不可用或仍失败则记录跳过该类的警告。`--javap` 还会请求对成功解析的类进行 javap 辅助检查。请检查警告和 `parser_engine` 字段；不同环境的检查覆盖范围可能不同。

## 检查内容

1. **归档与 ZIP 安全校验（`aar2uts/parser.py`）**：
   - 校验 ZIP 结构与 CRC、拦截路径穿越（zip-slip）与超限归档；`.aar` 强制要求存在 `AndroidManifest.xml`，并基于单次读取的字节快照计算 SHA-256。
2. **Manifest 解析与变更审计（`aar2uts/manifest.py`）**：
   - 支持文本 `AndroidManifest.xml` 与编译后的二进制 AXML（含资源映射表与字符串池降级提取），提取 `package`、`minSdkVersion`、`targetSdkVersion`、`<uses-permission>` / `<uses-permission-sdk-23>`，以及 `<activity>` / `<activity-alias>` / `<service>` / `<receiver>` / `<provider>` 组件。
3. **纯 Python `.class` 字节码与回调识别（`aar2uts/classfile.py`）**：
   - 解析 `0xCAFEBABE` 魔数、常量池（含 `Utf8`、`Class`、`NameAndType`、双槽位 `Long`/`Double`、`MethodHandle`、`InvokeDynamic`、`Module` 等）、`MethodParameters`、访问标志、`public`/`protected` 构造方法/方法/字段，以及回调/监听接口（`Listener`、`Callback`、`Observer`、`Handler`、`Delegate` 等）。
   - 将 JVM 类型描述符映射为 UTS / TypeScript 类型（`string`、`number`、`boolean`、`void`、`Array<T>`、`any`）。
4. **16 KB ELF `PT_LOAD` 与 JNI `.dynsym` 审计（`aar2uts/elf_check.py`）**：
   - 遍历 `jni/<abi>/*.so`（`upgrade` 同时覆盖 `lib/<abi>/*.so`）的 ELF32/ELF64 程序头表，校验所有 `PT_LOAD` 段的 `p_align >= 16384` 与偏移同余 `(p_offset - p_vaddr) % p_align == 0`，并解析 `.dynsym`/`.dynstr` 中的 `JNI_OnLoad` / `Java_*` 导出符号。
   - 当 `elf64_count == 0`（纯 Java/Kotlin AAR 或仅含 32 位 `.so`）时，诚实报告 `no_64bit_native_libs`，不虚报为“已通过 16 KB 验证”。

## `aar2uts upgrade` 升级审计流程（`aar2uts/upgrade.py`）

```sh
python -m aar2uts upgrade <old_archive> <new_archive> --out <new_dir> [--plugin-dir <existing_uts_plugin>] [--allow-permission-additions]
```

`upgrade` 对新旧版本进行四维兼容性审计，并在全新的 `--out <new_dir>` 目录生成 6 个确定性产物（目标路径已存在时——哪怕是空目录——严格拒绝覆盖并退出 `2`、`E_OUTPUT_EXISTS`）：

| 输出文件 | 用途说明 |
| --- | --- |
| `report.json` | 完整四维升级审计 JSON 报告（同时输出至 `stdout`） |
| `report.md` | 可直接用于 PR 审查的 Markdown 摘要 |
| `report.html` | 无脚本（zero-script）、严格 CSP 的静态 HTML 报告 |
| `uts-migration.patch` | **只读**统一 diff 补丁预览，保留 `@UTSJS.keepAlive` 与 `activeSubscriptionId` 防护 |
| `uts-migration-notes.md` | 涵盖回调、公开方法、权限与 `minSdkVersion` 的迁移核对清单 |
| `chaos-regression.json` | 符合 `droid-chaos` Scenario v1 规范的回归草稿（`airgap_enable` -> `assert_airgap` -> `trim_memory` -> `process_kill` -> `logcat_wait`） |

- **对 `--plugin-dir` 严格只读**：当提供 `--plugin-dir` 时，仅只读读取 `<existing_uts_plugin>/utssdk/*` 以保留用户自定义类型并生成 `uts-migration.patch`，**绝不**原地修改任何项目文件。
- **严禁伪造目标 App 包名**：`chaos-regression.json` 显式使用 `<REPLACE_WITH_APP_PACKAGE>` / `<REPLACE_WITH_LAUNCHER_ACTIVITY>` 占位标记（`package_name: "replace.with.app.package"`、`activity: ".REPLACE_WITH_LAUNCHER_ACTIVITY"`），运行 `droid-chaos` 前须填入真实宿主 App 信息。
- **`--allow-permission-additions`**：将新增 `<uses-permission>` 从阻断项（退出码 `1`）降级为告警（无其他破坏性变更时退出 `0`）。

## 退出码与 JSON 约定

| 退出码 | 输出流 | 含义 |
| --- | --- | --- |
| `0` | stdout JSON | `inspect` 通过（`pass` 或 `no_64bit_native_libs`）、`generate` 成功创建脚手架，或 `upgrade` 未发现破坏性变更、16 KB 退化及未授权权限新增 |
| `1` | stdout JSON | `inspect` 发现 64 位 `.so` 未满足 16 KB 对齐或 ELF 无效；或 `upgrade` 发现 JVM/JNI 破坏性变更、16 KB 对齐失败/退化、新增 `exported="true"` 组件、`minSdkVersion` 升高或未允许的权限新增 |
| `2` | stderr JSON | 参数错误、文件缺失/损坏、`--plugin-dir` 或 `utssdk/interface.uts` 缺失、`.aar` 缺少 `AndroidManifest.xml`、非法 ZIP 路径或 `--out` 已存在（`E_OUTPUT_EXISTS`） |

稳定错误码：`E_ARGUMENT`、`E_NOT_FOUND`、`E_ARCHIVE`、`E_OUTPUT_EXISTS`、`E_OUTPUT_PARENT`、`E_IO`、`E_PARSE`。完整契约见 [设计契约](docs/design/contract.md)。

`generate` 即使发现原生库对齐失败，也可创建脚手架并返回 `0`。请检查返回的 `native_libs` 与 `warnings`；生成成功不表示 SDK 检查通过。如需对齐与兼容性门禁，请使用 `inspect` 或 `upgrade`。

## 生成的 UTS 插件目录结构（`generate`）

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

针对识别到的回调/监听接口与注册方法，`utssdk/app-android/index.uts` 会生成 `@UTSJS.keepAlive` 标注与 `activeSubscriptionId` 过期订阅防护（`const subscriptionId = ++activeSubscriptionId` 与 `if (subscriptionId !== activeSubscriptionId) return`，参考 [uniapp-uts-sdk-starter](https://github.com/LeeJUNhao791/uniapp-uts-sdk-starter)）。

## 可选只读 MCP 适配器

核心 CLI 无需任何第三方依赖。如需为 Agent 提供只读本地 MCP stdio 工具：

```sh
pip install -r requirements-mcp.txt
python server.py
```

`server.py` 采用延迟/条件导入 `mcp==2.3.0`，仅暴露两个严格只读工具（`read_only_hint=True`、`open_world_hint=False`）：

- `aar2uts_inspect(archive_path)`：调用 `python -B -m aar2uts inspect` 并返回 `{exit_code, report}`。
- `aar2uts_upgrade_audit(old_archive, new_archive, allow_permission_additions=False)`：在内存中执行四维升级审计（零文件写入）并返回 `{exit_code, report}`。

Agent 使用指引见 [SKILL.md](SKILL.md)。

## 适用边界与诚实声明

- **纯静态分析**：不执行 Android Gradle 构建、不合并资源或 R8 混淆规则、不通过 JNI 加载 `.so`（含动态 `RegisterNatives`），也不运行模拟器或真机测试。
- **类型推断边界**：未带 `-parameters` 编译的字节码不含参数名（默认生成 `arg0`、`arg1`...）；非原始类型的外部 Java 对象参数/返回值在 `interface.uts` 中映射为 `any`，需开发者按 SDK 文档完善。
- **拒绝覆盖与只读保证**：`generate` 与 `upgrade` 严格拒绝已存在的 `--out` 目标，且 `upgrade` 绝不修改 `--plugin-dir`。
- **下游必检项**：生成的 `uni_modules` 插件或补丁应用后必须在 HBuilderX 工程编译 Android 自定义调试基座并在真机实测；运行 `droid-chaos` 前须替换 `chaos-regression.json` 中的宿主 App 占位符。

## 参与贡献与许可

请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md) 与 [CHANGELOG.md](CHANGELOG.md)。本项目基于 [MIT License](LICENSE) 开源。

See [PageGuard upgrade advisories / 16KB 升级建议](docs/pageguard.md) for native-byte hashes and supplier rebuild actions without changing upgrade exit semantics.
