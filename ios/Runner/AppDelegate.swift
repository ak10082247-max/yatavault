import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var privacyShieldView: UIView?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
  }

  // Disable iOS state restoration so UI state is never serialized to disk.
  override func application(
    _ application: UIApplication,
    shouldSaveSecureApplicationState coder: NSCoder
  ) -> Bool {
    return false
  }

  override func application(
    _ application: UIApplication,
    shouldRestoreSecureApplicationState coder: NSCoder
  ) -> Bool {
    return false
  }

  // Cover window before iOS captures an App Switcher snapshot.
  override func applicationWillResignActive(_ application: UIApplication) {
    if let window = self.window, privacyShieldView == nil {
      let shield = UIView(frame: window.bounds)
      shield.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      shield.backgroundColor = UIColor(red: 0.04, green: 0.05, blue: 0.08, alpha: 1.0)
      window.addSubview(shield)
      privacyShieldView = shield
    }
    super.applicationWillResignActive(application)
  }

  override func applicationDidBecomeActive(_ application: UIApplication) {
    privacyShieldView?.removeFromSuperview()
    privacyShieldView = nil
    super.applicationDidBecomeActive(application)
  }
}
