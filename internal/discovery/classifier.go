package discovery

import (
	"strings"

	"github.com/homesnitch/homesnitch/internal/model"
)

// Classification is the deterministic result of applying Class A/B/C/D rules.
type Classification struct {
	Class       model.PolicyClass
	DeviceType  string
	Reason      string
	Recommended string // "local_only" for cameras/IoT where appropriate
}

// Classify assigns a policy class from concrete evidence only. Evidence is
// checked from most specific (device type) to least specific (vendor).
func Classify(obs model.DiscoveryObservation) Classification {
	vendor := strings.ToLower(obs.Vendor)
	vc := strings.ToLower(obs.DHCPVendorClass)
	host := strings.ToLower(obs.Hostname)
	ssdp := strings.ToLower(obs.SSDPServer + " " + obs.SSDPType)
	svcs := strings.ToLower(strings.Join(obs.MDNSServices, " "))
	hay := strings.Join([]string{vendor, vc, host, ssdp, svcs}, " ")

	// --- Class C: cameras, printers, single-purpose IoT ------------------
	if strings.Contains(svcs, "_rtsp._tcp") || containsAny(hay, "hikvision", "dahua", "reolink", "amcrest", "axis communications", "wyze cam", "doorbell", "ipcam", "ip camera", "nvr", "rtsp cam") {
		return Classification{Class: model.ClassC, DeviceType: "Camera", Reason: "camera/RTSP evidence", Recommended: "local_only"}
	}
	if strings.Contains(svcs, "_ipp._tcp") || strings.Contains(svcs, "_pdl-datastream._tcp") || strings.Contains(svcs, "_printer._tcp") ||
		containsAny(host, "printer", "laserjet", "officejet", "deskjet", "epson", "brother") ||
		(containsAny(vendor, "brother", "epson", "lexmark", "kyocera", "xerox")) {
		return Classification{Class: model.ClassC, DeviceType: "Printer", Reason: "printer service or vendor", Recommended: "local_only"}
	}
	iotVendors := []string{"espressif", "tuya", "shelly", "sonoff", "itead", "tapo", "kasa", "wemo", "signify", "philips hue", "smartthings", "lifx", "aqara", "lumi united", "ecobee", "nest labs", "ring llc", "chamberlain", "myq", "bond home", "esp32", "particle industries", "raspberry pi"}
	iotTokens := []string{"esp_", "esp-", "esp32", "shelly", "sonoff", "tapo", "tuya", "smartplug", "smart plug", "smartbulb", "smart bulb", "thermostat", "doorbell", "garage", "iot", "sensor", "lightbulb", "hue bridge", "philips-hue", "plug-", "bulb-"}
	if containsAny(vendor, iotVendors...) || containsAny(host, iotTokens...) || containsAny(vc, "espressif", "tuya", "shelly") {
		return Classification{Class: model.ClassC, DeviceType: guessIoTType(hay), Reason: "IoT vendor or hostname pattern", Recommended: "local_only"}
	}

	// --- Class B: media devices & consoles --------------------------------
	mediaServices := []string{"_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_amzn-wplay._tcp", "_dial._tcp", "_mediathek"}
	mediaTokens := []string{"tizen", "webos", "web os", "roku", "firetv", "fire tv", "aft", "playstation", "ps5", "ps4", "ps3", "xbox", "nintendo", "bravia", "sonos", "chromecast", "googlecast", "android tv", "google tv", "apple tv", "appletv", "smarttv", "smart tv", "smart-tv", "mediarenderer", "mediaserver", "vizio", "directv", "sky q", "crkey", "shield android tv"}
	if containsAny(svcs, mediaServices...) || containsAny(hay, mediaTokens...) || containsAny(vendor, "roku", "vizio", "sonos", "nintendo", "sony interactive", "playstation") {
		return Classification{Class: model.ClassB, DeviceType: guessMediaType(hay, svcs), Reason: "media service, SSDP advertisement, or vendor", Recommended: "none"}
	}

	// --- Class A: personal / interactive computing ------------------------
	personalVendors := []string{"apple", "intel", "dell", "lenovo", "asustek", "asustek computer", "micro-star", "msi", "microsoft", "samsung electronics", "xiaomi", "oneplus", "oppo", "vivo", "google", "framework", "razer", "huawei", "motorola", "lg electronics", "sony mobile", "hon hai", "compal", "quanta", "pegatron", "wistron", "liteon", "hp inc", "hewlett packard"}
	personalVC := []string{"android-dhcp", "msft", "windows", "dhcpcd", "udhcp", "apple", "darwin", "iphone", "ipad", "android", "linux", "ubuntu", "fedora", "systemd-networkd", "networkmanager"}
	personalHost := []string{"iphone", "ipad", "ipod", "pixel", "galaxy", "sm-", "moto", "macbook", "imac", "mac-mini", "macmini", "desktop-", "laptop-", "thinkpad", "surface", "linux-desktop", "ubuntu", "fedora", "archlinux", "oneplus", "xperia", "redmi", "poco"}
	if containsAny(vc, personalVC...) || containsAny(host, personalHost...) || containsAny(vendor, personalVendors...) || isPersonalDHCPFingerprint(obs.DHCPFingerprint) {
		return Classification{Class: model.ClassA, DeviceType: guessPersonalType(vendor, vc, host, obs.DHCPFingerprint), Reason: "personal computing vendor, DHCP fingerprint, or hostname", Recommended: "none"}
	}

	return Classification{Class: model.ClassD, DeviceType: "Unknown", Reason: "no confident match; owner should assign a class", Recommended: "review"}
}

func containsAny(hay string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(hay, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func guessIoTType(hay string) string {
	switch {
	case containsAny(hay, "camera", "cam", "doorbell", "rtsp"):
		return "Camera"
	case containsAny(hay, "plug", "shelly", "sonoff", "tapo", "smart plug"):
		return "Smart Plug"
	case containsAny(hay, "bulb", "light", "hue", "lifx"):
		return "Smart Light"
	case containsAny(hay, "thermostat", "ecobee", "nest"):
		return "Thermostat"
	case containsAny(hay, "speaker", "echo", "alexa"):
		return "Smart Speaker"
	case containsAny(hay, "raspberry pi"):
		return "Single-Board Computer"
	default:
		return "IoT Device"
	}
}

func guessMediaType(hay, svcs string) string {
	switch {
	case containsAny(hay, "playstation", "ps5", "ps4", "ps3", "xbox", "nintendo"):
		return "Game Console"
	case containsAny(hay, "sonos", "speaker", "homepod", "_raop", "_airplay"):
		return "Speaker / Streamer"
	case containsAny(hay, "chromecast", "_googlecast", "firetv", "fire tv", "appletv", "apple tv", "roku", "streaming", "crkey"):
		return "Streaming Device"
	case containsAny(hay, "tv", "bravia", "tizen", "webos", "vizio", "mediarenderer", "mediaserver"):
		return "Smart TV"
	default:
		return "Media Device"
	}
}

func isPersonalDHCPFingerprint(fp string) bool {
	switch fp {
	case "1,121,3,6,15,108,114,119,252",
		"1,3,6,15,119,252",
		"1,3,6,15,31,33,43,44,46,47,119,121,249,252",
		"1,3,6,15,26,28,51,58,59,43",
		"1,3,6,15,26,28,51,58,59",
		"1,28,2,3,15,6,119,12,44,47,26,121,42":
		return true
	}
	return false
}

func guessPersonalType(vendor, vc, host, fp string) string {
	all := vendor + " " + vc + " " + host
	switch {
	case containsAny(host, "iphone", "pixel", "galaxy", "sm-", "moto", "oneplus", "xperia", "redmi", "poco") ||
		(strings.Contains(all, "android") && !containsAny(all, "tv", "desktop", "laptop")) ||
		fp == "1,3,6,15,26,28,51,58,59,43":
		return "Phone"
	case containsAny(host, "ipad"):
		return "Tablet"
	case containsAny(host, "macbook", "laptop", "thinkpad", "surface"):
		return "Laptop"
	case containsAny(all, "desktop", "windows", "msft", "imac", "mac-mini", "macmini", "linux") ||
		fp == "1,3,6,15,31,33,43,44,46,47,119,121,249,252":
		return "Desktop"
	case strings.Contains(vendor, "apple"):
		return "Phone"
	default:
		return "Computer"
	}
}
