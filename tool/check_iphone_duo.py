"""Check the iPhone Duo prerequisites of the compiled iOS application."""
import plistlib
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("Usage: python3 tool/check_iphone_duo.py path/to/Runner.app")

with (Path(sys.argv[1]) / "Info.plist").open("rb") as stream:
    app = plistlib.load(stream)

sdk = app.get("DTSDKName", "")
version = sdk.removeprefix("iphonesimulator").removeprefix("iphoneos")
if not version or not version[0].isdigit() or tuple(map(int, version.split("."))) < (27, 1):
    raise SystemExit("Build with the iOS 27.1 SDK or later.")
if 1 not in app.get("UIDeviceFamily", []) or app.get("UIRequiresFullScreen"):
    raise SystemExit("Enable the iPhone family and window resizing.")
if not app.get("UIApplicationSceneManifest", {}).get("UISceneConfigurations"):
    raise SystemExit("The app must support the scene lifecycle.")
for orientation in ("Portrait", "PortraitUpsideDown", "LandscapeLeft", "LandscapeRight"):
    if "UIInterfaceOrientation" + orientation not in app.get("UISupportedInterfaceOrientations", []):
        raise SystemExit(f"Missing iPhone orientation {orientation}")
print(f"iPhone Duo build prerequisites passed ({sdk}).")
