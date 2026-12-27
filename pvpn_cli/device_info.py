import uuid
from typing import Dict, Any

class DeviceInfoProvider:
    SPOOFED_APP_VERSION = "5.22.38.0"
    
    def __init__(self):
        # Generate some realistic Android device fingerprinting data
        self.android_version = "17"
        self.manufacturer = "samsung"
        self.model = "SM-S921U"  # Galaxy S24
        self.language = "en"
        self.region_code = "US"
        self.timezone = "America/New_York"
        # Standard UTC offset in minutes with the sign inverted (UTC-5 -> 300),
        # the same way the Android app computes it from TimeZone.rawOffset
        self.timezone_offset = 300
        
        # Stable per host and device model, acts as the Android ID: a new device
        # profile must not keep the identifier of the previous one
        device_id = f"{uuid.getnode()}:{self.model}"
        self.device_hash = self._java_string_hashcode(device_id)

    def _java_string_hashcode(self, s: str) -> int:
        h = 0
        for c in s:
            h = (31 * h + ord(c)) & 0xFFFFFFFF
        return ((h + 0x80000000) & 0xFFFFFFFF) - 0x80000000

    def get_spoofed_user_agent(self) -> str:
        # Matches logic in Kotlin DeviceInfoProvider
        cap_manufacturer = self.manufacturer.capitalize()
        device_name = f"{cap_manufacturer} {self.model}"
        # Wire value, not branding: Proton matches it against x-pm-appversion, so it
        # must stay identical to the Android app. Never rename it with the project.
        return f"ProtonVPN/{self.SPOOFED_APP_VERSION} (Android {self.android_version}; {device_name})"

    def build_challenge_payload(self) -> Dict[str, Any]:
        """
        Builds the JSON payload required for the `vpn-android-v4-challenge-0`
        """
        return {
            "Payload": {
                "vpn-android-v4-challenge-0": {
                    "type": "me.proton.core.challenge.data.frame.ChallengeFrame.Device",
                    "v": self.SPOOFED_APP_VERSION,
                    "appLang": self.language,
                    "timezone": self.timezone,
                    "deviceName": self.device_hash,
                    "regionCode": self.region_code,
                    "timezoneOffset": self.timezone_offset,
                    "isJailbreak": False,
                    "preferredContentSize": "1.0",
                    "storageCapacity": 256.0,
                    "isDarkmodeOn": False,
                    "keyboards": ["com.samsung.android.honeyboard"]
                }
            }
        }
