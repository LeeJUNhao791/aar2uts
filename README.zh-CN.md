# aar2uts

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar2uts)](https://github.com/LeeJUNhao791/aar2uts/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

仅使用 Python 3.11+ 标准库静态分析 Android `.aar` / `.jar` 归档、生成 uni-app UTS Android 插件脚手架、执行四维 SDK 升级兼容性审计（`aar2uts upgrade`）、审计 HarmonyOS NEXT NAPI 与 ArkTS 迁移（`aar2uts harmony-audit`）、运行 **`uni-app x` 双端 UTS 一致性门禁（Android ↔ HarmonyOS NEXT，`aar2uts uts-parity`）**，以及执行 **Android WebView / DeepLink / H5↔UTS 桥接安全门禁（`aar2uts bridge-audit`）**。

当前稳定发布版本为 **v0.6.1**。变更见 [CHANGELOG.md](CHANGELOG.md)；`python -m aar2uts --version` 返回当前版本。

### Android WebView、DeepLink 与 H5↔UTS 桥接安全门禁（`bridge-audit`）

![aar2uts bridge-audit 15 秒离线终端演示：展示 BR101-BR302 检出、hardened 通过退出 0 与防覆盖退出 2](docs/assets/bridge-audit-demo.gif)

![aar2uts bridge-audit 流程：BR1xx WebView/SSL 与 @JavascriptInterface、BR2xx Intent/DeepLink 与 BR3xx H5<->UTS 数据及配置门禁](docs/assets/bridge-audit-demo.svg)

> **仅做离线静态桥接安全门禁**：`bridge-audit` 100% 离线运行于 Python 3.11+ 标准库，对 `<project-or-plugin-dir>` 严格只读并拒绝符号链接，自动脱敏本机路径（`<USER_HOME>`）与密钥前缀（`<REDACTED_SECRET>`），并以仅创建模式输出 `report.json`、`report.md`、无脚本严格 CSP 的 `report.html`（含内联纯 SVG 桥接攻击面卡片）及独立的 `bridge-audit.svg`。静态检查不能替代动态渗透测试与 Android 真机验证。演示输出完全由离线合成夹具实测采集（[原始脱敏记录](docs/assets/bridge-audit-transcript.txt)、[演示脚本](examples/run_bridge_audit_demo.py)）。

### `uni-app x` 双端 UTS 一致性门禁（`uts-parity`）

![aar2uts uts-parity 15 秒离线终端演示：展示 UP101-UP302 漂移检出、clean 通过退出 0 与防覆盖退出 2](docs/assets/uts-parity-demo.gif)

![aar2uts uts-parity 流程：UP1xx 导出契约一致性、UP2xx Android/鸿蒙权限对称性与 UP3xx 原生 ABI 及 16 KB 联动检查](docs/assets/uts-parity-demo.svg)

> **仅做离线静态一致性门禁**：`uts-parity` 100% 离线运行于 Python 3.11+ 标准库，对 `<plugin-dir>` 严格只读并拒绝符号链接，自动脱敏本机路径（`<USER_HOME>`）与密钥前缀（`<REDACTED_SECRET>`），且拒绝覆盖已有 `--out`。静态门禁通过不能替代 **HBuilderX + DevEco Studio** 编译以及 **Android + HarmonyOS NEXT 真机**验证。演示输出完全由离线合成夹具实测采集（[原始脱敏记录](docs/assets/uts-parity-transcript.txt)、[演示脚本](examples/run_uts_parity_demo.py)）。

### HarmonyOS NEXT NAPI 与 UTS 一致性门禁（`harmony-audit`）

![aar2uts harmony-audit 15 秒离线终端演示：展示 HM1xx/HM2xx 规则、JNI 到 NAPI 一对一映射、HM3xx 脚手架、PASS 退出 0 与防覆盖退出 2](docs/assets/harmony-audit-demo.gif)

![aar2uts harmony-audit 流程：HM1xx ArkTS 严格类型审计、HM2xx JNI 到 Node-API 审计与 HM3xx 只读脚手架](docs/assets/harmony-audit-demo.svg)

> **仅做静态审计与脚手架草稿**：`harmony-audit` 100% 离线运行于 Python 3.11+ 标准库，自动脱敏本机用户路径（`<USER_HOME>`）与密钥前缀（`<REDACTED_SECRET>`），绝不修改 `--plugin-dir` 或 `--native-src`，且拒绝覆盖已有 `--out`。生成的 `harmony-scaffold/` 仍需在 **DevEco Studio + HBuilderX** 中编译并在 **HarmonyOS NEXT 真机**验证。演示输出完全由离线合成夹具实测采集（[原始脱敏记录](docs/assets/harmony-audit-transcript.txt)、[演示脚本](examples/run_harmony_demo.py)）。

### Android AAR 检查、UTS 脚手架与四维升级审计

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

# 4. 只读审计插件本地及显式解析 AAR 的当前绝对 ELF64 16 KB 对齐状态
python -m aar2uts audit-16k path/to/existing-uts-plugin --json

# 5. 运行 HarmonyOS NEXT ArkTS/UTS + JNI->Node-API 一致性门禁（严格退出码 0/1/2）
python -m aar2uts harmony-audit path/to/vendor-sdk.aar \
  --plugin-dir path/to/existing-uts-plugin --native-src path/to/jni-cpp \
  --out path/to/harmony-audit-out --format text --fail-on high

# 6. 运行 Android <-> HarmonyOS NEXT 双端 UTS 插件一致性门禁（UP101-UP302，退出码 0/1/2）
python -m aar2uts uts-parity examples/uts-dual-drift --require-harmony --out path/to/parity-out --format text
python -m aar2uts uts-parity examples/uts-dual-clean --require-harmony --json

# 7. 审计 Android WebView、DeepLink 与 H5<->UTS 桥接安全（BR101-BR302，退出码 0/1/2）
python -m aar2uts bridge-audit examples/leaky-uts-bridge --out path/to/bridge-out --format text
python -m aar2uts bridge-audit examples/hardened-uts-bridge --format json

# 8. 运行自包含离线演示与完整单元测试套件
python -B examples/run_bridge_audit_demo.py
python -B examples/run_uts_parity_demo.py
python -B examples/run_harmony_demo.py
python -B -m unittest discover -s tests -v
```

工具先使用纯 Python `.class` 解析器；`inspect` / `generate` 解析失败时会自动尝试 `PATH` 中的 JDK `javap`，不可用或仍失败则记录跳过该类的警告。`--javap` 还会请求对成功解析的类进行 javap 辅助检查。请检查警告和 `parser_engine` 字段；不同环境的检查覆盖范围可能不同。

## Android WebView、DeepLink 与 H5↔UTS 桥接安全门禁（`bridge-audit`）

- **`BR1xx` — WebView 与 `@JavascriptInterface` 桥接加固**：
  - `BR101`（`high`）：检测 Kotlin/Java/UTS 源码及随包 `.aar`/`.jar` 字节码（精确识别 `iconst_1`/`iconst_0`）中的 `setAllowFileAccessFromFileURLs(true)`、`setAllowUniversalAccessFromFileURLs(true)`、`MIXED_CONTENT_ALWAYS_ALLOW` 与 `onReceivedSslError` 调用 `handler.proceed()`。
  - `BR102`（`high`）：检测未做 origin/白名单校验且触达 `Runtime.exec`、`ProcessBuilder`、`File`、`FileInputStream`、`ContentResolver`、`ClipboardManager` 或 `SharedPreferences` 的 `@JavascriptInterface` 方法，以及经 `aar2uts/classfile.py` 检出的 `.aar`/`.jar` 字节码 `@JavascriptInterface` 暴露。
- **`BR2xx` — Intent 重定向与 DeepLink / 组件劫持**：
  - `BR201`（`high`）：检测 `Intent.parseUri(..., URI_INTENT_SCHEME)` 或传入 `getParcelableExtra` 未清空 `component`/`selector` 且未校对 `resolveActivity` 白名单即传递给 `startActivity`/`startService`/`sendBroadcast`。
  - `BR202`（`high`）：检测 `AndroidManifest.xml` 中缺少 `android:autoVerify="true"` 的 HTTP/HTTPS `<data android:scheme=...>`，以及未配置 `android:permission` 的导出 `<activity>`/`<receiver>`/`<service>`。
- **`BR3xx` — `uni-app` H5↔UTS 敏感数据、路径穿越与配置合规**：
  - `BR301`（`high`）：检测缺少隐私同意/权限校验的 IMEI/OAID/MAC/ANDROID_ID/通讯录/剪贴板读取、易受 `../` 穿越影响的文件路径参数，以及无白名单校验的动态反射（`Class.forName`/`loadClass`/`getDeclaredMethod`）。
  - `BR302`（`high`/`medium`）：检测 `utssdk/app-android/config.json` / `AndroidManifest.xml` 中缺少说明的超宽权限（`MANAGE_EXTERNAL_STORAGE`、`READ_PHONE_STATE`、`REQUEST_INSTALL_PACKAGES` 等）或 `usesCleartextTraffic="true"`。
- **仅创建报告与自动脱敏**：支持 `--format text|json|markdown|html`，并在仅创建 `--out <new-dir>` 下输出 `report.json`、`report.md`、无脚本严格 CSP 的 `report.html`（`script-src 'none'`，内联纯 SVG 桥接攻击面卡片）及独立的 `bridge-audit.svg`。

## `uni-app x` 双端 UTS 一致性门禁（`uts-parity`）

完整 `UP1xx`–`UP3xx` 规则与边界说明见 [`docs/uts-parity.md`](docs/uts-parity.md)。

- **`UP1xx` — `interface.uts` ↔ `app-android/index.uts` 与 `app-harmony/index.uts` 导出及契约一致性**：
  - `UP101`（`high`）：`utssdk/interface.uts` 中声明的导出函数、类型、枚举或错误码常量（`ERR_*`）在 `app-android/index.uts` 或 `app-harmony/index.uts` 中缺失（启用 `--require-harmony` 时缺少 `app-harmony/index.uts` 同样阻断）。
  - `UP102`（`high`）：Android 与 HarmonyOS 导出函数契约漂移（`async`/`Promise` 与同步返回值不一致、必填参数个数不一致，或缺少 `UniError`/`ERR_*` 错误码处理）。
- **`UP2xx` — Android ↔ HarmonyOS NEXT 权限与清单对称性**：
  - `UP201`（`high`）：`app-android/AndroidManifest.xml` 或 `app-android/config.json` 声明的敏感权限（蓝牙、相机、定位、麦克风、存储/媒体、通讯录、日历、传感器/健康、生物识别）在纯标准库 JSON5 解析的 `app-harmony/module.json5`（`requestPermissions`）中缺少对应 `ohos.permission.*` 映射，或反向缺失。
  - `UP202`（`high`）：`module.json5` 中的 HarmonyOS `user_grant` 敏感权限缺少上架商店必填的 `reason` 或 `usedScene`（`abilities`、`when`）元数据。
- **`UP3xx` — 双端原生二进制 ABI 与 Android 16 KB 对齐联动**：
  - `UP301`（`high`）：复用 `aar2uts/elf_check.py` 扫描 `app-android/libs/*.aar` 与 `*.so`，标记所有 4 KB 对齐的 `arm64-v8a` / ELF64 原生库（`PT_LOAD p_align < 16384`）。
  - `UP302`（`high`）：审计 `app-harmony/libs/*.har`（同时支持 TAR/TGZ 与 ZIP 格式并防护路径穿越与符号链接）及解包 `*.so`，校验与 Android 原生 `.so` 的 `arm64-v8a` 对等性，并标记不受支持或冗余的历史 ABI（`armeabi`、`armeabi-v7a`、`x86`、`x86_64`）。
- **仅创建报告与自动脱敏**：支持 `--format text|json|markdown|html`（或 `--json`）；指定 `--out <new-dir>` 时以仅创建模式输出 `uts-parity-report.json`、`uts-parity-report.md` 及无脚本严格 CSP 的 `uts-parity-report.html`（`script-src 'none'`），全量自动脱敏 `<USER_HOME>` 与 `<REDACTED_SECRET>`。

## HarmonyOS NEXT NAPI 与 UTS 一致性门禁（`harmony-audit`）

完整规则与边界说明见 [`docs/harmony-audit.md`](docs/harmony-audit.md)。

- **`HM1xx` — UTS × ArkTS 严格类型与并发审计**（提供 `--plugin-dir` 时只读扫描 `utssdk/**/*.uts` / `*.ts`）：
  - `HM101`（`high`）：跨 UTS 插件边界返回或传入未显式声明 `interface`/`type` 的匿名对象字面量（触发 ArkCompiler 严格结构类型报错）。
  - `HM102`（`high`）：ArkTS AOT 禁止的动态 JS/TS 写法（`any`/`unknown`、无类型导出参数、`eval(`、`new Function(`、`Object.assign(`、`delete`、`for..in`、动态下标属性赋值）。
  - `HM103`（`medium`/`high`）：缺少鸿蒙 `UIAbilityContext` 对应实现的 Android 专属生命周期/上下文依赖（`UTSAndroid`、`android.content.Context`、`Activity`、`Looper.getMainLooper`），以及缺少 `activeSubscriptionId` 过期防护、`dispose()` 释放或 `@Sendable` 说明的跨线程回调注册。
- **`HM2xx` — Android `.so` ELF 与 C/C++ JNI → 鸿蒙 Node-API（`napi_*`）迁移审计**：
  - `HM201`（`high`）：复用 `elf_check.py` 解析 `.so` `.dynsym` 导出的 `JNI_OnLoad` / `Java_*` 或 C/C++ `JNIEXPORT`，要求迁移至 `napi_module_register` + `napi_define_properties`，并输出确定性 **1 对 1 JNI → Node-API 符号映射表**。
  - `HM202`（`high`）：异步 JNI 线程原语（`AttachCurrentThread`、`DetachCurrentThread`、`JavaVM`、`NewGlobalRef`）或未配对释放的 `napi_create_threadsafe_function`，要求迁移至 **`napi_create_threadsafe_function`** + **`napi_call_threadsafe_function`** + 显式 **`napi_release_threadsafe_function`** 防 UAF 崩溃。
  - `HM203`（`medium`）：C/C++ JNI 动态 JVM 反射（`FindClass`、`GetMethodID`、`GetFieldID`、`CallVoidMethod`、`CallObjectMethod`），要求改为 NAPI 显式属性读取（`napi_get_named_property`、`napi_get_value_string_utf8`、`napi_create_object`）。
  - 纯 Java AAR（`elf64_count == 0`、0 个 `.so`）诚实报告 `no_native_jni_surface`，零误报。
- **`HM3xx` — 仅创建模式鸿蒙脚手架与报告**（`--out <new_dir>`，目标已存在时退出 `2` / `E_OUTPUT_EXISTS`）：
  - 输出 `report.json`、`report.md`、无脚本严格 CSP 的 `report.html`（`script-src 'none'`）、`harmony-scaffold/utssdk/app-harmony/index.uts`（`UIAbilityContext` + `activeSubscriptionId` + `dispose()`）、`harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp`（存在 JNI 符号或 `--native-src` 时生成）及 `harmony-scaffold/README-harmony-migration.md`。
- **强制自动脱敏**：在 stdout、stderr、所有报告和脚手架中自动将本机路径（`C:\Users\*`、`D:/Users/*`、`/Users/*`、`/home/*`）替换为 `<USER_HOME>`，将常见密钥前缀（`sk-`、`ghp_`、`github_pat_`、`AKIA`、`AIza`、`xoxb-`）替换为 `<REDACTED_SECRET>`。

## Android 静态检查内容

[`audit-16k`](docs/audit-16k.md) 提供插件本地与显式解析 AAR 的当前绝对 ELF64 16 KB 检查，绑定插件/容器/原生字节 SHA-256 与供应商重建建议；完整范围通过为 0、发现不合规为 1、缺失/损坏/无适用 ELF64 为 2，不改变旧 `upgrade` 相对比较语义，也不代表最终 APK/RELRO 或真机已验证。

1. **归档与 ZIP 安全校验（`aar2uts/parser.py`）**：
   - 校验 ZIP 结构与 CRC、拦截路径穿越（zip-slip）与超限归档；`.aar` 强制要求存在 `AndroidManifest.xml`，并基于单次读取的字节快照计算 SHA-256。
2. **Manifest 解析与变更审计（`aar2uts/manifest.py`）**：
   - 支持文本 `AndroidManifest.xml` 与编译后的二进制 AXML（含资源映射表与字符串池降级提取），提取 `package`、`minSdkVersion`、`targetSdkVersion`、`<uses-permission>` / `<uses-permission-sdk-23>`，以及 `<activity>` / `<activity-alias>` / `<service>` / `<receiver>` / `<provider>` 组件。
3. **纯 Python `.class` 字节码与回调识别（`aar2uts/classfile.py`）**：
   - 解析 `0xCAFEBABE` 魔数、常量池（含 `Utf8`、`Class`、`NameAndType`、双槽位 `Long`/`Double`、`MethodHandle`、`InvokeDynamic`、`Module` 等）、`MethodParameters`、访问标志、`public`/`protected` 构造方法/方法/字段，以及回调/监听接口（`Listener`、`Callback`、`Observer`、`Handler`、`Delegate` 等）。
   - 将 JVM 类型描述符映射为 UTS / TypeScript 类型（`string`、`number`、`boolean`、`void`、`Array<T>`、`any`）。
4. **16 KB ELF `PT_LOAD` 与 JNI `.dynsym` 审计（`aar2uts/elf_check.py`）**：
   - 遍历 `jni/<abi>/*.so`（`upgrade`、`harmony-audit` 与 `uts-parity` 同时覆盖 `lib/<abi>/*.so`）的 ELF32/ELF64 程序头表，校验所有 `PT_LOAD` 段的 `p_align >= 16384` 与偏移同余 `(p_offset - p_vaddr) % p_align == 0`，并解析 `.dynsym`/`.dynstr` 中的 `JNI_OnLoad` / `Java_*` 导出符号。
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
| `0` | stdout | `inspect` 通过（`pass` 或 `no_64bit_native_libs`）、`generate` 成功创建脚手架、`upgrade` 无破坏性变更、`audit-16k` 通过、`harmony-audit` 未达到 `--fail-on` 阈值，或 `uts-parity` 未发现 `UP1xx`–`UP3xx` 漂移 |
| `1` | stdout | `inspect` 发现 64 位 `.so` 未满足 16 KB 对齐或 ELF 无效；`upgrade` 发现 JVM/JNI/16 KB/Manifest 破坏性变更；`audit-16k` 发现不合规 ELF64；`harmony-audit` 发现阻断性 `HM1xx`/`HM2xx`；或 `uts-parity` 发现 `UP101`–`UP302` 漂移 |
| `2` | stderr JSON | 参数错误、文件缺失/损坏、ELF 损坏、拒绝符号链接、`--plugin-dir` 或 `--native-src` 缺失、`.aar` 缺少 `AndroidManifest.xml`、非法归档路径或 `--out` 已存在（`E_OUTPUT_EXISTS`） |

稳定错误码：`E_ARGUMENT`、`E_NOT_FOUND`、`E_ARCHIVE`、`E_OUTPUT_EXISTS`、`E_OUTPUT_PARENT`、`E_IO`、`E_PARSE`。完整契约见 [设计契约](docs/design/contract.md)。

`generate` 即使发现原生库对齐失败，也可创建脚手架并返回 `0`。请检查返回的 `native_libs` 与 `warnings`；生成成功不表示 SDK 检查通过。如需门禁检查，请使用 `inspect`、`audit-16k`、`upgrade`、`harmony-audit` 或 `uts-parity`。

## 生成的 UTS 插件目录结构（`generate`）

可选 [`--thread-safe-callbacks`](docs/thread-safe-callbacks.md) 提供面向 uni-app Vue 3 Android / HBuilderX 5.07 的主线程派发模板预览（仅支持单 void 方法、无参数或 String 参数的直接接口；闭包真正执行时复检订阅编号；不支持的签名在创建输出前退出 2，默认生成行为不变）。仍需核对 SDK 线程约定、HBuilderX 编译与真机运行。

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

针对识别到的回调/监听接口与注册方法，`utssdk/app-android/index.uts` 会生成 `@UTSJS.keepAlive` 标注与 `activeSubscriptionId` 过期订阅防护（`const subscriptionId = ++activeSubscriptionId` 与 `if (subscriptionId !== activeSubscriptionId) return`，与 [uniapp-uts-sdk-starter v0.3.0](https://github.com/LeeJUNhao791/uniapp-uts-sdk-starter) 协同对齐）。

## 可选只读 MCP 适配器

核心 CLI 无需任何第三方依赖。如需为 Agent 提供只读本地 MCP stdio 工具：

```sh
pip install -r requirements-mcp.txt
python server.py
```

`server.py` 采用延迟/条件导入 `mcp==2.3.0`，暴露三个严格只读工具（`read_only_hint=True`、`open_world_hint=False`）：

- `aar2uts_inspect(archive_path)`：调用 `python -B -m aar2uts inspect` 并返回 `{exit_code, report}`。
- `aar2uts_upgrade_audit(old_archive, new_archive, allow_permission_additions=False)`：在内存中执行四维升级审计（零文件写入）并返回 `{exit_code, report}`。
- `aar2uts_harmony_audit(archive_path, plugin_dir=None, native_src=None, fail_on="high")`：在内存中执行 HarmonyOS NEXT NAPI 与 UTS 一致性审计（零文件写入、自动脱敏）并返回 `{exit_code, report}`。

Agent 使用指引见 [SKILL.md](SKILL.md)。

## 适用边界与诚实声明

- **纯静态分析**：不执行 Android Gradle 构建、DevEco Studio NAPI CMake 编译、HBuilderX 打包、R8 混淆合并、JNI `RegisterNatives` 加载，也不运行模拟器或真机测试。
- **类型推断边界**：未带 `-parameters` 编译的字节码不含参数名（默认生成 `arg0`、`arg1`...）；非原始类型的外部 Java 对象参数/返回值在 `interface.uts` 中映射为 `any`，需开发者按 SDK 文档完善。
- **拒绝覆盖与只读保证**：`generate`、`upgrade`、`audit-16k`、`harmony-audit` 与 `uts-parity` 严格拒绝已存在的 `--out` 目标，`uts-parity` 拒绝符号链接，绝不修改 `--plugin-dir` 或 `--native-src`。
- **下游必检项**：Android 插件须在 HBuilderX 编译自定义调试基座真机验证，鸿蒙 `harmony-scaffold/` 与 `app-harmony/` 插件须在 DevEco Studio + HBuilderX 编译并在真机验证；运行 `droid-chaos` 前须替换 `chaos-regression.json` 中的宿主 App 占位符。

## 参与贡献与许可

请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md) 与 [CHANGELOG.md](CHANGELOG.md)。本项目基于 [MIT License](LICENSE) 开源。

See [PageGuard upgrade advisories / 16KB 升级建议](docs/pageguard.md) for native-byte hashes and supplier rebuild actions without changing upgrade exit semantics.
