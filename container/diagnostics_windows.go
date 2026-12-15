package main

func inspectProcess(pid int) M {
	return M{"pid": pid, "measurement": "Доступно в Linux-контейнере"}
}

func systemResources(string) M {
	return M{"measurement": "Полные измерения доступны в Linux-контейнере"}
}
