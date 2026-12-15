package main

import (
	"errors"
	pathpkg "path"
	"strings"
)

func validateDataMount(path, info string) error {
	path = pathpkg.Clean(path)
	best := ""
	bestFS := ""
	bestOptions := ""
	for _, line := range strings.Split(info, "\n") {
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		left, right := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(left) < 6 || len(right) < 1 {
			continue
		}
		mount := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\134`, `\`).Replace(left[4])
		if mount == "/" || (path != mount && !strings.HasPrefix(path, mount+"/")) {
			continue
		}
		if len(mount) > len(best) {
			best = mount
			bestFS = right[0]
			bestOptions = left[5]
		}

	}
	if best != "" {
		if bestFS == "tmpfs" || bestFS == "ramfs" {
			return errors.New("/data находится в RAM: нужен постоянный mount")
		}
		if strings.Contains(","+bestOptions+",", ",ro,") {
			return errors.New("Постоянный mount /data доступен только для чтения")
		}
		return nil
	}
	return errors.New("Не подключён постоянный mount /data. Новое пустое хранилище не создавалось")
}
