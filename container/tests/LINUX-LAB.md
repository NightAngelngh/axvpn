# Изолированный Linux-стенд

Этот стенд работает только внутри отдельной QEMU VM. В нём нет сетевой карты QEMU (`-nic none`); veth и два network namespace создаются внутри гостя. HTTPS, Shadowsocks и DNS обслуживаются локальным fixture. Внешний интернет и рабочий MikroTik не нужны.

Использовались QEMU 10.2.0 и ядро Alpine 3.22.2 virt / Linux 6.12.51-0-virt. Скачивайте их с официальных qemu.org/Alpine и проверяйте опубликованные контрольные суммы. Ядро и каталог modules должны быть из одного modloop. В исходниках AxVPN они не включены. Для повторения нужен каталог modules/6.12.51-0-virt с распакованными .ko и modules.dep.

Сначала соберите AMD64 образ по scripts/build.ps1. Далее в корне проекта, с закреплённым Go и CGO_ENABLED=0:

```powershell
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
New-Item -ItemType Directory -Force build/lab | Out-Null
go test -c -o build/lab/axvpn-tests .
go build -o build/lab/labserver ./tests/labserver
go -C cores/sing-box build -mod=readonly -tags 'with_quic,with_utls,axvpn_fixture_servers' -o ../../build/lab/fixture-core .
python scripts/linux-lab-initrd.py --modules /path/to/modules --output build/lab
qemu-system-x86_64 -machine q35 -accel tcg -cpu max -m 1024 -display none -monitor none -serial stdio -no-reboot -nic none -kernel /path/to/vmlinuz-virt -initrd build/lab/system.cpio.gz -append 'console=ttyS0 rdinit=/init panic=-1 axvpn_lab=1' -drive 'file=build/lab/data.img,format=raw,if=virtio'
```

Не добавляйте в эту команду реальные диски, рабочие каталоги или сетевые интерфейсы. `data.img` — новый одноразовый файл 16 МиБ: тест заполняет его до ENOSPC и может форматировать при первом запуске. Скрипт /init и helper не предназначены для запуска на хосте или роутере. Тест дополнительно требует метку образа и переменные среды, созданные сборщиком initrd.

Успех: `AXVPN_KERNEL_LAB_RESULT=0`, строки PASS, затем выключение VM. Повторите ту же команду с прежним data.img: проверяются сохранённый пароль, подписка и автоматический запуск выбранного выхода. После проверки VM выключается без общего sync; операции сохранения AxVPN выполняют fsync самостоятельно.

Проверяется реальный путь клиента veth → policy rule/blackhole → TUN → Shadowsocks → HTTPS/DNS; 20 переключений, отсутствие прямого обхода при SIGKILL ядра, восстановление, отказ сохранения на полном диске и доступность панели при ошибках mount/runtime. Это функциональная проверка Linux, не измерение производительности CPU/NAND и не подтверждение каждой RouterOS/модели.

Обычные unit/native тесты безопасно пропускают изолированные системные тесты без метки. Для серверных inbounds в native тестах задайте AXVPN_TEST_SERVER_CORE отдельно от производственного AXVPN_TEST_CORE. Fixture не входит в образ.
