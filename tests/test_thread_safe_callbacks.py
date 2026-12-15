"""Opt-in callback template checks; the scheduler test does not prove Android runtime behavior."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from aar2uts.classfile import ACC_ABSTRACT, ACC_INTERFACE, ACC_PUBLIC
from aar2uts.errors import Aar2UtsError, E_ARGUMENT
from aar2uts.generator import generate_uts_plugin
from tests.fixtures_builder import build_aar_bytes, build_class_bytes


def fixture(descriptor="(Ljava/lang/String;Ljava/lang/String;)V", *, interface=True, parents=None):
    callback = build_class_bytes("synthetic/DemoListener",
        access_flags=ACC_PUBLIC | ACC_ABSTRACT | (ACC_INTERFACE if interface else 0), interfaces=parents,
        methods=[{"name": "onEvent", "descriptor": descriptor, "flags": ACC_PUBLIC | ACC_ABSTRACT}])
    sdk = build_class_bytes("synthetic/DemoScanner", methods=[
        {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
        {"name": "start", "descriptor": "(Lsynthetic/DemoListener;)Z", "flags": ACC_PUBLIC},
        {"name": "stop", "descriptor": "()V", "flags": ACC_PUBLIC}])
    return build_aar_bytes(manifest_bytes=b"<manifest/>", classes={
        "synthetic/DemoListener.class": callback, "synthetic/DemoScanner.class": sdk})


class ThreadSafeCallbackTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aar2uts-dispatch-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.aar = self.root / "synthetic.aar"
        self.aar.write_bytes(fixture())

    def test_default_is_unchanged_and_opt_in_has_delivery_time_guard(self):
        default = self.root / "default"
        generate_uts_plugin(self.aar, default)
        self.assertNotIn('getDispatcher', (default / 'utssdk/app-android/index.uts').read_text())
        out = self.root / "opt-in"
        report = generate_uts_plugin(self.aar, out, thread_safe_callbacks=True)
        source = (out / 'utssdk/app-android/index.uts').read_text(encoding='utf-8')
        self.assertIn('@UTSJS.keepAlive', source)
        self.assertIn('const subscriptionId = ++nextSubscriptionId', source)
        self.assertIn('getDispatcher("main").async', source)
        self.assertGreater(source.index('if (subscriptionId !== activeSubscriptionId)',
                                        source.index('getDispatcher("main").async')),
                           source.index('getDispatcher("main").async'))
        self.assertEqual(report['callback_dispatch']['target'], 'uni-app Vue 3 Android')
        self.assertFalse(report['callback_dispatch']['device_verified'])
        self.assertFalse(report['callback_dispatch']['hbuilderx_compiled'])
        package = json.loads((out / 'package.json').read_text(encoding='utf-8'))
        self.assertEqual(package['engines']['HBuilderX'], '^5.07')
        self.assertIn('onHide', (out / 'README-generated.md').read_text(encoding='utf-8'))

    def test_sdk_parameter_names_cannot_shadow_dispatch_state(self):
        registration = ['accepted', 'registering', 'previousSubscriptionId', 'nextSubscriptionId',
                        'activeSubscriptionId', 'subscriptionId', 'listener']
        event = ['registering', 'activeSubscriptionId', 'subscriptionId', 'callback']
        callback = build_class_bytes('synthetic/DemoListener',
            access_flags=ACC_PUBLIC | ACC_ABSTRACT | ACC_INTERFACE, methods=[{
                'name': 'onEvent', 'descriptor': '(' + 'Ljava/lang/String;' * len(event) + ')V',
                'param_names': event, 'flags': ACC_PUBLIC | ACC_ABSTRACT}])
        sdk = build_class_bytes('synthetic/DemoScanner', methods=[
            {'name': 'start', 'descriptor': '(' + 'Z' * len(registration) + 'Lsynthetic/DemoListener;)Z',
             'param_names': registration + ['receiver'], 'flags': ACC_PUBLIC},
            {'name': 'stop', 'descriptor': '(ZZ)V', 'param_names': ['nextSubscriptionId', 'activeSubscriptionId'],
             'flags': ACC_PUBLIC}])
        self.aar.write_bytes(build_aar_bytes(manifest_bytes=b'<manifest/>', classes={
            'synthetic/DemoListener.class': callback, 'synthetic/DemoScanner.class': sdk}))
        for enabled in (False, True):
            out = self.root / str(enabled)
            generate_uts_plugin(self.aar, out, thread_safe_callbacks=enabled)
            source = (out / 'utssdk/app-android/index.uts').read_text(encoding='utf-8')
            suffix = '2' if enabled else ''
            args = [name + suffix for name in registration[:-1]] + ['listener', 'listener' + suffix]
            self.assertIn('.start(' + ', '.join(args) + ')', source)
            self.assertIn('callback(' + ', '.join(name + suffix for name in event) + ')', source)
            self.assertIn(f'.stop(nextSubscriptionId{suffix}, activeSubscriptionId{suffix})', source)

    def test_nonvoid_and_unknown_callback_shapes_refused_before_output(self):
        for i, (descriptor, interface) in enumerate((('()Z', True),
                ('([Ljava/lang/String;)V', True), ('(Lsynthetic/Result;)V', True),
                ('(I)V', True), ('()V', False))):
            with self.subTest(descriptor=descriptor, interface=interface):
                self.aar.write_bytes(fixture(descriptor, interface=interface))
                out = self.root / f'refused-{i}'
                with self.assertRaises(Aar2UtsError) as caught:
                    generate_uts_plugin(self.aar, out, thread_safe_callbacks=True)
                self.assertEqual(caught.exception.code, E_ARGUMENT)
                self.assertFalse(out.exists())
        self.aar.write_bytes(build_aar_bytes(manifest_bytes=b'<manifest/>'))
        with self.assertRaises(Aar2UtsError):
            generate_uts_plugin(self.aar, self.root / 'no-callback', thread_safe_callbacks=True)
        self.aar.write_bytes(fixture(parents=['synthetic/UnknownParent']))
        with self.assertRaises(Aar2UtsError):
            generate_uts_plugin(self.aar, self.root / 'inherited', thread_safe_callbacks=True)

    @unittest.skipUnless(shutil.which('node'), 'Optional Node deterministic scheduler not on PATH')
    def test_actual_generated_closures_in_deterministic_scheduler(self):
        out = self.root / 'scheduled'
        generate_uts_plugin(self.aar, out, thread_safe_callbacks=True)
        proc = subprocess.run(['node', str(Path(__file__).with_name('callback_delivery.cjs')),
            str(out / 'utssdk/app-android/index.uts'), 'start', 'stop',
            'invalidateSubscriptionGuard', 'onEvent'], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('PASS deterministic main delivery', proc.stdout)

    def test_cli_opt_in_and_synchronous_return_not_silently_wrapped(self):
        cmd = [sys.executable, '-B', '-m', 'aar2uts', 'generate', str(self.aar),
               '--out', str(self.root / 'cli'), '--thread-safe-callbacks']
        proc = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('callback_dispatch', json.loads(proc.stdout))
        self.aar.write_bytes(fixture('()Z'))
        proc = subprocess.run([*cmd[:cmd.index('--out')], '--out', str(self.root / 'nonvoid'),
                               '--thread-safe-callbacks'], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stderr)['error']['code'], E_ARGUMENT)
        self.assertFalse((self.root / 'nonvoid').exists())


if __name__ == '__main__':
    unittest.main()
