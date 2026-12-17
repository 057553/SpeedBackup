"""Cross-check the installed APK entry points against the native admission tests."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JAVA = ROOT / 'webview/app/src/main/java'

class BootstrapLeaseTest(unittest.TestCase):
    def test_active_launch_paths(self):
        launcher = (JAVA/'LauncherActivity.kt').read_text(encoding='utf8')
        bootstrap = (JAVA/'BackendBootstrap.java').read_text(encoding='utf8')
        api = (JAVA/'RuntimeDeployment.kt').read_text(encoding='utf8')
        self.assertLess(launcher.index('speedscan launch-current'),launcher.index('bootstrap(apk,hostUser)'))
        self.assertIn('Os.execv(exe,new String[]{exe,"speedscan","deploy"',bootstrap)
        self.assertIn('bootstrap(apk,user)',api)
        for path in [ROOT/'start.sh',ROOT/'tools/tools.sh',ROOT/'tools/cmd']:
            self.assertFalse(path.exists())

    def test_upgrade_pins_backend_before_any_launch(self):
        launcher = (JAVA/'LauncherActivity.kt').read_text(encoding='utf8')
        api = (JAVA/'RuntimeDeployment.kt').read_text(encoding='utf8')
        gradle = (ROOT/'webview/app/build.gradle.kts').read_text(encoding='utf8')
        self.assertIn('MessageDigest.getInstance("SHA-256").digest(nativeBytes)', gradle)
        steps = ['nativeHandle(filesDir)', 'Os.fstat(handle.fileDescriptor)', 'toybox sha256sum $path',
                 'matchesBundledNative(probe.code, digest, path, BuildConfig.NATIVE_SHA256)',
                 'return@use null', 'speedscan launch-current', 'needsBootstrap(warm?.code, stdout, lines)',
                 'bootstrap(apk,hostUser)']
        offsets = [launcher.index(step) for step in steps]
        self.assertEqual(offsets, sorted(offsets))
        self.assertIn('code == 75 && output.isEmpty()', api)
        self.assertNotIn('warm.code == 2', launcher)
        self.assertIn('diagnostics.none { it.startsWith("LAUNCH_CURRENT ") }', api)

    def test_desktop_handoff_preserves_root_and_session_boundary(self):
        from xml.etree import ElementTree
        manifest = ElementTree.parse(ROOT/'webview/AndroidManifest.xml')
        android = '{http://schemas.android.com/apk/res/android}'
        providers = [n for n in manifest.findall('application/provider')
                     if n.get(android+'name') == '.DesktopHandoffProvider']
        self.assertEqual([n.get(android+'exported') for n in providers], ['false'])
        launcher = (JAVA/'LauncherActivity.kt').read_text(encoding='utf8')
        dex = (ROOT/'dex/app/src/main/java/com/xayah/dex/AppListReturn.java').read_text(encoding='utf8')
        console = (ROOT/'rust/src/ui/web_console.rs').read_text(encoding='utf8')
        self.assertIn('Binder.getCallingUid() != 0', launcher)
        self.assertNotIn('gate.get(', launcher)
        self.assertIn('gate.thenAccept', launcher)
        self.assertEqual(launcher.count('SPEEDBACKUP_DESKTOP_HANDOFF=1'), 2)
        self.assertIn('console.substringBefore("/#") != host', launcher)
        self.assertLess(launcher.index('!launcher.unlocked()'), launcher.index('launcher.startActivity(view)'))
        self.assertIn('DESKTOP_READY {endpoint}', console)
        self.assertIn('DESKTOP_READY ', launcher)
        self.assertIn('DESKTOP_TARGET', dex)
        self.assertIn('DESKTOP_TARGET', console)
        self.assertLess(dex.index('if(!verify(info))', dex.index('String url=args[0]')),
                        dex.index('if(desktopRequest && desktopOrigin)'))
        self.assertIn('call(atm,"startActivityAsUser"', dex)

    def test_navigation_keys_share_the_visible_parent(self):
        menu = (JAVA/'NativeMenuPage.kt').read_text(encoding='utf8')
        editor = (JAVA/'NativeEditorPage.kt').read_text(encoding='utf8')
        history = (JAVA/'NativeBackHistory.kt').read_text(encoding='utf8')
        self.assertIn('if(panel==1 || menu.getJSONArray("info").length()==0)group else ""', menu)
        self.assertIn('val documentRoot=routeGroup().isEmpty()', menu)
        self.assertIn('panel==2->1', menu)
        for line in menu.splitlines():
            if 'menuRoute(' in line:
                self.assertNotIn('$group', line)
        render = editor[editor.index('override fun render(model:JSONObject)'):]
        self.assertLess(render.index('selection.page.coerceIn('), render.index('val baseRoute='))
        self.assertIn('put("sectionRoute",baseRoute)', render)
        self.assertIn('live!==lastParent', history)

    def test_deployment_excludes_other_launchers_until_exit(self):
        # The Android unit test exercises flock on the real deployment helper.
        body=(ROOT/'rust/src/runtime/deployment.rs').read_text(encoding='utf8')
        self.assertIn('fn lease_excludes_another_launcher_until_release()',body)
        launch = body.index('.args(["speedscan", "console-start"])')
        self.assertLess(body.index('let _lease = lock('), launch)
        self.assertLess(body.index('publish(&root, dir, release)?'), launch)
        self.assertIn('.status()?', body[launch:body.index('fn still_owner')])
        self.assertIn('disk.ino() == running.ino()', body)
        self.assertNotIn('drop(_lease)',body)
        self.assertIn('speedscan update-lease',(JAVA/'ApkInstallActivity.kt').read_text(encoding='utf8'))

if __name__ == '__main__':
    unittest.main()
