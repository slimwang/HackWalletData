package okx

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const deviceProbeTimeout = 5 * time.Second

func currentDeviceContext() (deviceContext, error) {
	device := deviceContext{ExtensionID: ExtensionID}
	switch runtime.GOOS {
	case "darwin":
		device.PlatformOS = "mac"
		device.CPUModel = commandOutput("sysctl", "-n", "machdep.cpu.brand_string")
		if device.CPUModel == "" {
			device.CPUModel = macChipName()
		}
	case "windows":
		device.PlatformOS = "win"
		device.CPUModel = commandOutput("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name).Trim()")
		if device.CPUModel == "" {
			device.CPUModel = commandOutput("wmic.exe", "cpu", "get", "name", "/value")
			device.CPUModel = strings.TrimSpace(strings.TrimPrefix(device.CPUModel, "Name="))
		}
	case "linux":
		device.PlatformOS = "linux"
		device.CPUModel = linuxCPUModel()
	default:
		return device, fmt.Errorf("unsupported OKX device platform %q", runtime.GOOS)
	}
	if device.CPUModel == "" {
		return device, errors.New("could not determine the CPU model reported to the OKX extension")
	}
	return device, nil
}

func commandOutput(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), deviceProbeTimeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func macChipName() string {
	output := commandOutput("system_profiler", "SPHardwareDataType")
	for line := range strings.SplitSeq(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && (key == "Chip" || key == "Processor Name") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func linuxCPUModel() string {
	file, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer file.Close()
	var fallback string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model name":
			return strings.TrimSpace(value)
		case "Hardware", "Processor":
			if fallback == "" {
				fallback = strings.TrimSpace(value)
			}
		}
	}
	return fallback
}

// deviceFactors is the vault's randomPasswordParams: which device facts, by position, went into its password.
type deviceFactors struct {
	Version    int    `json:"version"`
	Successful []bool `json:"successfulList"`
}

// devicePassword is the suffix OKX appends to the password of a device-bound vault: the SHA-256 of the device
// facts the vault marks as used, or "" when none is.
func devicePassword(factors deviceFactors, device deviceContext) (string, error) {
	values, err := deviceFactorValues(factors.Version, device)
	if err != nil {
		return "", err
	}
	if len(factors.Successful) > len(values) {
		return "", fmt.Errorf("device factor list is longer than version %d supports", factors.Version)
	}
	var selected strings.Builder
	for i, used := range factors.Successful {
		if !used {
			continue
		}
		if values[i] == "" && factors.Version != 0 {
			return "", fmt.Errorf("device factor %s is unavailable", deviceFactorNames(factors.Version)[i])
		}
		selected.WriteString(values[i])
	}
	if selected.Len() == 0 {
		return "", nil
	}
	digest := sha256.Sum256([]byte(selected.String()))
	return hex.EncodeToString(digest[:]), nil
}

func deviceFactorValues(version int, device deviceContext) ([]string, error) {
	switch version {
	case 0:
		return []string{""}, nil
	case 1:
		return []string{device.PlatformOS, device.ExtensionID, device.CPUModel}, nil
	default:
		return nil, fmt.Errorf("unsupported device factor version %d", version)
	}
}

func deviceFactorNames(version int) []string {
	switch version {
	case 0:
		return []string{"legacy_empty_value"}
	case 1:
		return []string{"platform_os", "extension_id", "cpu_model"}
	default:
		return nil
	}
}
