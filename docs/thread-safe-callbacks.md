# Optional main-dispatch callback template

```sh
python -B -m aar2uts generate sdk.aar --out new-plugin --thread-safe-callbacks
```

The flag is opt-in and writes only a new plugin directory. Default generation
is unchanged. This preview targets **uni-app Vue 3 Android, HBuilderX 5.07**;
it is not a uni-app x compatibility claim. The generated package's minimum
HBuilderX engine is `^5.07` only when the flag is selected (default `^4.0`
remains unchanged).

Only direct ordinary interfaces with a single `void` callback method and zero
or `java.lang.String` parameters are accepted. Inherited interfaces, abstract
classes, multiple methods, return values, arrays, primitives, custom mutable
objects, skipped/unreadable class surfaces and unknown parser fallback
surfaces are rejected with `E_ARGUMENT`/exit 2 before creating output. These
restrictions avoid asynchronously rewriting synchronous return-value
contracts or pretending to know how to preserve mutable native arguments.
Static interface recognition still cannot establish an SDK's thread, timing,
registration, cancellation or error-handling contract. Review that contract
before using the generated scaffold.

The template retains `@UTSJS.keepAlive`, captures the existing subscription
token at registration and schedules each callback using
`UTSAndroid.getDispatcher("main").async`. It checks that token **inside the
queued closure**, immediately before invoking the captured receiver. Stop or
explicit invalidation after posting therefore suppresses pending old results,
including stop/re-subscribe with the same receiver object. String arguments
are captured unchanged and successive callbacks are queued in emission order.
No SDK/receiver exceptions are caught to manufacture success. This flag changes
delivery timing to asynchronous; an SDK that requires synchronous listener
execution needs a different, reviewed integration.

For a registration method returning primitive Java `boolean`, the template
assumes `true` accepts the new listener and `false` rejects it. A rejected or
throwing call leaves the previous listener active unless another operation
invalidated it. Events from a new listener can queue during registration.
Delivery requires that listener to be active when the main queue drains.
Check this convention against your SDK before using the template.

Wire the generated `invalidateSubscriptionGuard()` into **both `onHide` and
`onUnload`**, before native release, and review inferred stop/unregister method
wiring. Class names alone cannot prove the native lifecycle contract. The
generator's existing single active subscription scope is preserved.

[DCloud's Android guide](https://doc.dcloud.net.cn/uni-app-x/plugin/uts-for-android.html#_2-4-线程环境差异)
documents different default threads for uni-app and uni-app x and demonstrates
main-dispatch operations. The [UTSAndroid API](https://doc.dcloud.net.cn/uni-app-x/uts/utsandroid.html#getdispatcher)
documents the dispatcher used by the frozen 5.07 baseline. As accessed on
2026-12-12, that API page also marks it deprecated in favor of `uni.createWorker`.
This preview does not upgrade the user's toolchain or claim support for every
newer platform/runtime. Raw Android `Handler` delivery is not substituted for
the platform dispatcher.

The observed local toolchain set is HBuilderX about plugin
`5.07.2026041006`, UTS compiler `5.07.2026031018.5705`, executable file version
`5.05.2026033004`, and Android UTS development plugin `1.4.9-2026011015`.
These observed component versions are not one asserted unified latest version.
Generation itself sets `hbuilderx_compiled: false` and `device_verified: false`.

On 2026-12-12, an independent copy of the known starter listener and the
generated source-fixture plugin both passed the existing real UTS compiler's
UTS-to-Kotlin stage and bundled Kotlin JVM type compilation against actual
uni-app runtime JARs. [The finite compile record](callback-compile-20261212.json)
binds their source revisions, input/UTS hashes, observed component versions and
exit codes. This covers those two module/type compilation scenes only; full
HBuilderX project builds, APK packaging, JS/UTS bridge delivery and Android
dispatch/device behavior remain unverified. Generation flags still describe
generation itself, which does not run a compiler.

Python tests cover default behavior, supported/refused signatures, CLI output
and create-only behavior. If Node is on PATH, the synthetic generated source
is also executed after removing its limited UTS type syntax, using a
deterministic mock dispatcher. It checks repeated ordered delivery, a queued
stop, stop/restart with a reused receiver, explicit unload invalidation and
observable SDK/receiver errors. This is **source/mock scheduler evidence**,
not UTS compilation, actual Android main-thread execution, a JS bridge,
device acceptance or proof that crashes have been eliminated.

中文：`--thread-safe-callbacks` 是可选模板预览，只面向上述 uni-app Vue 3 Android /
5.07 工具链。首版只接受单个 void 方法、无参数或 String 参数的普通直接接口；
不把同步返回值回调异步化。保留 keepAlive 与既有订阅编号，在真正执行的排队闭包内
再检查编号，避免停止、卸载或重新订阅前已经排队的旧结果被送出。需要调用方在
onHide/onUnload 主动失效并释放 SDK。静态接口不等于已知 SDK 线程语义；源模板和
模拟调度测试不等于 HBuilderX 编译、真实桥接或设备运行证据。
