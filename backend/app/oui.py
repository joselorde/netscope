from pathlib import Path
from typing import Dict, List

# Built-in curated OUI prefixes for instant offline vendor lookup
BUILTIN_OUI: Dict[str, str] = {
    "00000C": "Cisco Systems",
    "000142": "Cisco Systems",
    "000C29": "VMware",
    "005056": "VMware",
    "001C42": "Parallels",
    "080027": "Oracle VirtualBox",
    "525400": "QEMU / KVM",
    "00155D": "Microsoft Hyper-V",
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading",
    "E45F01": "Raspberry Pi Trading",
    "D83ADD": "Raspberry Pi Trading",
    "2CCF67": "Raspberry Pi Trading",
    "001132": "Synology",
    "9009D0": "Synology",
    "00089B": "QNAP Systems",
    "245EBE": "QNAP Systems",
    "001788": "Philips Hue / Signify",
    "18B430": "Nest Labs / Google",
    "F4F5D8": "Google",
    "3C5AB4": "Google",
    "D4F547": "Google",
    "001A11": "Google",
    "F0EF86": "Google",
    "000393": "Apple",
    "000A95": "Apple",
    "0017F2": "Apple",
    "001CB3": "Apple",
    "002500": "Apple",
    "28CFE9": "Apple",
    "3C15C2": "Apple",
    "A45E60": "Apple",
    "F01898": "Apple",
    "ACBC32": "Apple",
    "DC2B2A": "Apple",
    "001B63": "Apple",
    "38C986": "Apple",
    "00163E": "Xen / Citrix",
    "001E67": "Intel Corporate",
    "001B21": "Intel Corporate",
    "3C970E": "Intel Corporate",
    "A0369F": "Intel Corporate",
    "B49691": "Intel Corporate",
    "00E04C": "Realtek Semiconductor",
    "52544C": "Realtek Semiconductor",
    "00133B": "Realtek Semiconductor",
    "00248C": "ASUSTek Computer",
    "049226": "ASUSTek Computer",
    "1C872C": "ASUSTek Computer",
    "2CFDA1": "ASUSTek Computer",
    "F02F74": "ASUSTek Computer",
    "001D7E": "Cisco-Linksys",
    "00259C": "Cisco-Linksys",
    "C05627": "Belkin / Linksys",
    "0014BF": "Cisco-Linksys",
    "002722": "Ubiquiti Networks",
    "0418D6": "Ubiquiti Networks",
    "24A43C": "Ubiquiti Networks",
    "44D9E7": "Ubiquiti Networks",
    "687251": "Ubiquiti Networks",
    "7483C2": "Ubiquiti Networks",
    "788A20": "Ubiquiti Networks",
    "802AA8": "Ubiquiti Networks",
    "B4FBE4": "Ubiquiti Networks",
    "DC9FDB": "Ubiquiti Networks",
    "F09FC2": "Ubiquiti Networks",
    "FC4596": "Ubiquiti Networks",
    "000C42": "MikroTik",
    "4C5E0C": "MikroTik",
    "64D154": "MikroTik",
    "6C3B6B": "MikroTik",
    "744D28": "MikroTik",
    "B869F4": "MikroTik",
    "CC2DE0": "MikroTik",
    "D4CA6D": "MikroTik",
    "E48D8C": "MikroTik",
    "14CC20": "TP-Link Technologies",
    "50C7BF": "TP-Link Technologies",
    "60E327": "TP-Link Technologies",
    "98DED0": "TP-Link Technologies",
    "A42BB0": "TP-Link Technologies",
    "B0BE76": "TP-Link Technologies",
    "C025E9": "TP-Link Technologies",
    "D80D17": "TP-Link Technologies",
    "E8DE27": "TP-Link Technologies",
    "F4F26D": "TP-Link Technologies",
    "001B11": "D-Link",
    "1C7EE5": "D-Link",
    "28107B": "D-Link",
    "00146C": "Netgear",
    "204E7F": "Netgear",
    "4494FC": "Netgear",
    "A040A0": "Netgear",
    "C40415": "Netgear",
    "001083": "HP / Hewlett Packard",
    "001E0B": "HP / Hewlett Packard",
    "3C5282": "HP / Hewlett Packard",
    "705A0F": "HP / Hewlett Packard",
    "9C8E99": "HP / Hewlett Packard",
    "001422": "Dell",
    "001E4F": "Dell",
    "180373": "Dell",
    "B8CA3A": "Dell",
    "F8B156": "Dell",
    "001B77": "Intel Corporate",
    "0021CC": "Lenovo",
    "28D244": "Lenovo",
    "54EE75": "Lenovo",
    "98FA9B": "Lenovo",
    "001599": "Samsung Electronics",
    "002454": "Samsung Electronics",
    "3423BA": "Samsung Electronics",
    "5001BB": "Samsung Electronics",
    "8C7712": "Samsung Electronics",
    "BC72B1": "Samsung Electronics",
    "CC07AB": "Samsung Electronics",
    "001E10": "Huawei Technologies",
    "04F938": "Huawei Technologies",
    "20F3A3": "Huawei Technologies",
    "4846FB": "Huawei Technologies",
    "70723C": "Huawei Technologies",
    "286C07": "Xiaomi Communications",
    "640980": "Xiaomi Communications",
    "7811DC": "Xiaomi Communications",
    "F8A45F": "Xiaomi Communications",
    "008077": "Brother Industries",
    "30055C": "Brother Industries",
    "000048": "Seiko Epson",
    "0026AB": "Seiko Epson",
    "000085": "Canon",
    "180CAC": "Canon",
    "001217": "Cisco-Linksys",
    "4419B6": "Hikvision Digital",
    "BCAD28": "Hikvision Digital",
    "C056E3": "Hikvision Digital",
    "3C1E04": "D-Link",
    "38AF29": "Dahua Technology",
    "9002A9": "Dahua Technology",
    "240AC4": "Espressif (ESP32/ESP8266)",
    "30AEA4": "Espressif (ESP32/ESP8266)",
    "5CCF7F": "Espressif (ESP32/ESP8266)",
    "A4CF12": "Espressif (ESP32/ESP8266)",
    "ECFAB8": "Espressif (ESP32/ESP8266)",
    "B4E62D": "Espressif (ESP32/ESP8266)",
    "00044B": "NVIDIA",
    "48B02D": "NVIDIA",
    "0009BF": "Nintendo",
    "98B6E9": "Nintendo",
    "00041F": "Sony Interactive",
    "283F69": "Sony",
    "FC0FE6": "Sony",
    "0050F2": "Microsoft",
    "281878": "Microsoft",
    "7C1E52": "Microsoft",
    "40B076": "ASUSTek Computer",
    "74D435": "Giga-Byte Technology",
    "E0D55E": "Giga-Byte Technology",
    "00D861": "Micro-Star Intl (MSI)",
    "4CCC6A": "Micro-Star Intl (MSI)",
    "18C04D": "Giga-Byte Technology",
    "001E8C": "ASUSTek Computer",
    "88D7F6": "ASUSTek Computer",
    "B06EBF": "ASUSTek Computer",
    "000420": "Logitech",
    "001D0F": "TP-Link Technologies",
    "0023CD": "TP-Link Technologies",
    "30DE4B": "TP-Link Technologies",
    "286BB4": "H3C / Network Device",
    "788CB5": "Ubiquiti / Network",
    "1C5974": "Sagemcom / Router",
    "001122": "Cimsys / Network",
    "A85E45": "ASUSTek Computer",
    "D05099": "ASRock Incorporation",
    "7085C2": "ASRock Incorporation",
    "002590": "Super Micro Computer",
    "AC1F6B": "Super Micro Computer",
    "001B24": "Quanta Computer",
    "001FC6": "ASUSTek Computer",
    "000F66": "Cisco-Linksys",
    "0026B9": "Dell",
    "F04DA2": "Dell",
    "E4B97A": "Dell",
    "000C76": "Micro-Star Intl (MSI)",
    "D8BBC1": "Micro-Star Intl (MSI)",
}

_EXTENDED_OUI: Dict[str, str] = {}
_LOADED = False


def _load_extended_oui() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    candidates = [
        Path(__file__).resolve().parent.parent / "data" / "oui.txt",
    ]
    for path in candidates:
        if not path.exists():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    # Support "AABBCC\tVendor" or "AABBCC000000 AABBCCFFFFFF Vendor"
                    parts = line.split(None, 2)
                    if len(parts) >= 3 and len(parts[0]) >= 6 and all(c in "0123456789abcdefABCDEF" for c in parts[0][:6]):
                        prefix = parts[0][:6].upper()
                        vendor = parts[2].strip()
                        if prefix not in _EXTENDED_OUI and vendor:
                            _EXTENDED_OUI[prefix] = vendor
                    elif "\t" in line:
                        p, v = line.split("\t", 1)
                        p = p.replace(":", "").replace("-", "").upper()[:6]
                        if len(p) == 6 and p not in _EXTENDED_OUI:
                            _EXTENDED_OUI[p] = v.strip()
        except Exception:
            pass


def lookup_vendor(mac: str) -> str:
    if not mac:
        return ""
    clean = mac.replace(":", "").replace("-", "").replace(".", "").upper()
    if len(clean) < 6:
        return ""
    prefix = clean[:6]
    if prefix in BUILTIN_OUI:
        return BUILTIN_OUI[prefix]
    _load_extended_oui()
    return _EXTENDED_OUI.get(prefix, "")


def classify_device(ip: str, hostname: str, vendor: str, open_ports: List[int], is_gateway: bool = False) -> str:
    if is_gateway or ip.endswith(".1") or ip.endswith(".254"):
        if any(p in open_ports for p in (53, 80, 443, 8291, 22)):
            return "router"

    h = (hostname or "").lower()
    v = (vendor or "").lower()
    ports = set(open_ports or [])

    if any(k in v for k in ("hikvision", "dahua", "axis", "reolink", "foscam")) or 554 in ports:
        return "camera"
    if any(k in v for k in ("brother", "epson", "canon", "xerox", "lexmark", "kyocera")) or any(p in ports for p in (515, 631, 9100)):
        return "printer"
    if any(k in v for k in ("synology", "qnap", "asustor", "western digital")) or 5000 in ports or 5001 in ports or "nas" in h:
        return "nas"
    if any(k in v for k in ("ubiquiti", "mikrotik", "cisco", "tp-link", "netgear", "d-link", "aruba", "sagemcom", "linksys")) or any(k in h for k in ("router", "gateway", "switch", "ap-", "unifi", "pfsense", "opnsense")):
        return "router"
    if any(k in v for k in ("vmware", "virtualbox", "qemu", "hyper-v", "parallels", "xen")):
        return "vm"
    if any(k in v for k in ("espressif", "philips", "nest", "tuya", "sonoff", "shelly", "raspberry")):
        return "iot"
    if any(k in v for k in ("nintendo", "playstation", "xbox")) or "xbox" in h or "ps5" in h:
        return "console"
    if any(k in h for k in ("iphone", "ipad", "android", "galaxy", "pixel", "redmi", "xiaomi", "oneplus")):
        return "mobile"
    if any(p in ports for p in (3306, 1433, 5432, 6379, 27017)) or "srv" in h or "server" in h:
        return "server"
    if any(p in ports for p in (3389, 445, 135, 139, 5900, 22)) or any(k in v for k in ("dell", "lenovo", "hp", "asus", "msi", "gigabyte", "asrock", "intel", "realtek", "apple", "microsoft")):
        return "desktop"
    return "unknown"
