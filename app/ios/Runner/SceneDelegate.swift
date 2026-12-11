import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  private let cover = UIView()

  override init() {
    super.init()
    cover.backgroundColor = .systemBackground
    cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    let center = NotificationCenter.default
    center.addObserver(self, selector: #selector(conceal(_:)), name: UIScene.willDeactivateNotification, object: nil)
    center.addObserver(self, selector: #selector(conceal(_:)), name: UIScene.didEnterBackgroundNotification, object: nil)
    center.addObserver(self, selector: #selector(reveal(_:)), name: UIScene.didActivateNotification, object: nil)
    center.addObserver(self, selector: #selector(captureChanged), name: UIScreen.capturedDidChangeNotification, object: nil)
  }

  @objc private func conceal(_ notification: Notification) {
    guard let window, let scene = notification.object as? UIWindowScene, scene === window.windowScene else { return }
    cover.frame = window.bounds
    window.addSubview(cover)
  }

  @objc private func reveal(_ notification: Notification) {
    guard let window, let scene = notification.object as? UIWindowScene, scene === window.windowScene else { return }
    captureChanged()
  }

  @objc private func captureChanged() {
    guard let window, let scene = window.windowScene else { return }
    if scene.activationState == .foregroundActive && !scene.screen.isCaptured {
      cover.removeFromSuperview()
    } else {
      cover.frame = window.bounds
      window.addSubview(cover)
    }
  }
}
