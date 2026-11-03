package recovery

import (
	"bufio"
	"errors"
	"os"
)

// ReadCandidateFile reads one candidate per line, dropping empty lines and exact duplicates while keeping the
// first occurrence's order (RFC-005 §2).
func ReadCandidateFile(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	var candidates []string
	seen := make(map[string]struct{})
	for scanner.Scan() {
		candidate := scanner.Text()
		if candidate == "" {
			continue
		}
		if _, duplicate := seen[candidate]; duplicate {
			continue
		}
		seen[candidate] = struct{}{}
		candidates = append(candidates, candidate)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, errors.New("password file contains no candidates")
	}
	return candidates, nil
}
