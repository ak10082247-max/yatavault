import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  private var privacyShieldView: UIView?

  // Disable UIScene state restoration so sensitive vault UI is never persisted.
  override func stateRestorationActivity(for scene: UIScene) -> NSUserActivity? {
    return nil
  }

  override func sceneWillResignActive(_ scene: UIScene) {
    if let windowScene = scene as? UIWindowScene,
       let window = windowScene.windows.first,
       privacyShieldView == nil {
      let shield = UIView(frame: window.bounds)
      shield.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      shield.backgroundColor = UIColor(red: 0.04, green: 0.05, blue: 0.08, alpha: 1.0)
      window.addSubview(shield)
      privacyShieldView = shield
    }
    super.sceneWillResignActive(scene)
  }

  override func sceneDidBecomeActive(_ scene: UIScene) {
    privacyShieldView?.removeFromSuperview()
    privacyShieldView = nil
    super.sceneDidBecomeActive(scene)
  }
}
