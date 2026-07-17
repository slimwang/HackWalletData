package okx

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func currentDeviceContext() (DeviceContext, error) {
	context := DeviceContext{ExtensionID: ExtensionID}
	switch runtime.GOOS {
	case "darwin":
		context.PlatformOS = "mac"
		context.CPUModel = commandOutput("sysctl", "-n", "machdep.cpu.brand_string")
		if context.CPUModel == "" {
			context.CPUModel = macChipName()
		}
	case "windows":
		context.PlatformOS = "win"
		context.CPUModel = commandOutput("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name).Trim()")
		if context.CPUModel == "" {
			context.CPUModel = commandOutput("wmic.exe", "cpu", "get", "name", "/value")
			context.CPUModel = strings.TrimSpace(strings.TrimPrefix(context.CPUModel, "Name="))
		}
	case "linux":
		context.PlatformOS = "linux"
		context.CPUModel = linuxCPUModel()
	default:
		return context, fmt.Errorf("unsupported OKX device platform %q", runtime.GOOS)
	}
	if context.CPUModel == "" {
		return context, fmt.Errorf("could not determine the CPU model reported to the OKX extension")
	}
	return context, nil
}

func commandOutput(name string, args ...string) string {
	output, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func macChipName() string {
	output := commandOutput("system_profiler", "SPHardwareDataType")
	for _, line := range strings.Split(output, "\n") {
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

func randomPassword(parsed ParsedVault) (string, error) {
	values, err := deviceFactorValues(parsed.RandomPasswordVersion, parsed.DeviceContext)
	if err != nil {
		return "", err
	}
	if len(parsed.SuccessfulList) > len(values) {
		return "", fmt.Errorf("OKX device factor list is longer than supported version %d", parsed.RandomPasswordVersion)
	}
	var selected strings.Builder
	for i, successful := range parsed.SuccessfulList {
		if !successful {
			continue
		}
		if values[i] == "" && parsed.RandomPasswordVersion != 0 {
			return "", fmt.Errorf("OKX device factor %s is unavailable", deviceFactorNames(parsed.RandomPasswordVersion)[i])
		}
		selected.WriteString(values[i])
	}
	if selected.Len() == 0 {
		return "", nil
	}
	digest := sha256.Sum256([]byte(selected.String()))
	return hex.EncodeToString(digest[:]), nil
}

func deviceFactorValues(version int, context DeviceContext) ([]string, error) {
	switch version {
	case 0:
		return []string{""}, nil
	case 1:
		return []string{context.PlatformOS, context.ExtensionID, context.CPUModel}, nil
	default:
		return nil, fmt.Errorf("unsupported OKX device factor version %d", version)
	}
}
