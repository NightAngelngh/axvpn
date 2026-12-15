# AxVPN 0.4.0

Панель доступна даже при ошибке VPN, TUN, runtime или постоянного диска. Транзит до готовности защитных маршрутов закрыт. Отсутствующий /data не создаёт новую пустую конфигурацию с паролем admin. Нужен отдельный mount постоянного каталога в /data; /run нужен в RAM. Старые state.enc/master.key совместимы, переносить подписки заново не требуется.

## Изменения

- Импорт из браузера выполняется в фоне. Диск, загрузка подписок и медленный ответ HTTP не держат общий mutex состояния. Сохранение публикует новое состояние только после успешной записи.
- Переключение имеет общий срок до двух минут с резервом на откат. В панели видны проверка, запуск, сохранение и откат; при ошибке диска выбор не сохраняется. Открытый прямой обход разрешён только выбранным режимом отказа.
- HTTPS измеряет реальный канал. Подробная проверка дополнительно отправляет DNS через SOCKS5 UDP того же выхода. Ошибка UDP/DNS не означает автоматически отказ HTTPS и не меняет политику отказа. Проверка выбранного канала использует работающий процесс.
- Наличие TUN/маршрута показывается отдельно. Проверка контейнера не подтверждает mangle, FastTrack, firewall или NAT на RouterOS. Доступ клиента из LAN проверяется отдельно.
- Пакетная проверка показывает выполненные, успешные, ошибочные и оставшиеся подключения, а также отмену или общий тайм-аут. Лёгкий status API не передаёт всю подписку при каждом опросе. Вкладка в фоне прекращает опрос.
- Диагностика содержит этап запуска, защитные маршруты, PID/RSS/число файлов, место на диске и безопасные события. Сырые логи и URL подписок не выдаются. Ошибки Xray временно удерживаются в ограниченном буфере RAM для классификации.
- Резервная копия .axb защищена отдельным паролем: PBKDF2-SHA256 и AES-256-GCM. После восстановления выход закрывается до ручного выбора, текущий пароль панели сохраняется. master.key не экспортируется. Ошибка пароля/целостности ничего не меняет.
- Начальный пароль admin обозначен предупреждением. Ограничение попыток входа раздельно по IP, с лимитом памяти и параллельных вычислений. При потере связи видны время последних данных и предупреждение.
- Производственный sing-box содержит только необходимые клиентские обработчики. Проверочные серверные обработчики собираются отдельно с axvpn_fixture_servers. Добавлен статический /bin/sh (BusyBox), набор диагностических команд и соответствующие исходники/лицензии.

## Сборка

Версии Go, sing-box и Xray сохранены и закреплены в versions.lock.json. BusyBox и его статическая libc закреплены в shell.lock.json, архивы исходников приложены в vendor/shell. Никакого latest при сборке нет. Собственные launcher используют официальные реализации протоколов.

```powershell
./scripts/build.ps1 -Go /path/to/go.exe -Python /path/to/python.exe -Architectures armv5,armv7,arm64,amd64
node tests/web_test.cjs
```

Результаты находятся в dist/. APK AxVPN Мастер 0.1.7 включает чистые ARMv5, ARM64 и AMD64 образы. Отдельный ARMv7 доступен в релизе. Архитектуры MIPS/TILE/PPC и x86 32 bit не поддерживаются.

## Обновление

Сначала экспортируйте .axb или сохраните каталог /data целиком, включая master.key. Остановите старый контейнер, импортируйте новый образ в другой root-dir, назначьте прежние veth и mounts, запустите новый. Два контейнера с одним /data одновременно не запускаются. Не повторяйте создание veth, mangle, NAT или маршрутов существующей установки. Для отката остановите новый и запустите старый с прежним /data. После восстановления .axb выбирайте профиль вручную.

По умолчанию панель на внутреннем IP:7070 по HTTP. В недоверенной сети включайте TLS либо используйте защищённый доступ до внутренней сети; пароль копии не защищает незашифрованный HTTP-сеанс. /bin/sh не означает наличие пакетного менеджера или полноценного Linux-дистрибутива.

## Проверка и границы

Локальные тесты охватывают импорт, идентичность/выбор, сохранение, ограниченный откат, медленный диск/ответ HTTP, отмену, резервное копирование и 200 последовательных переключений на управляемых процессах. Реальные локальные проверки ядер охватывают Hysteria2 с проверяемым TLS, TCP и UDP, VLESS/XHTTP и связанный отказ процессов. Проверки изолированной Linux VM используют отдельный тестовый сервер, veth, network namespace и TUN; это дополнительный стенд, а не доказательство совместимости каждой модели RouterOS.

Публикация и сборка не меняют установленные роутеры. Перед обновлением оборудования проверьте свободную постоянную память, mount /data, tmpfs /run и возможность отката. Встроенный NAND hAP ax² тесный: загружайте архив и выполняйте staging в RAM или на внешнем диске. Образы не содержат личных подписок и ключей.

## Файлы и размер

| Образ | Архив | Содержимое после распаковки |
| --- | ---: | ---: |
| ARM64 — hAP ax²/ax³, RB5009 | 22,87 МиБ | 59,21 МиБ |
| ARMv5 — универсальный ARM32, hAP ax S | 23,97 МиБ | 61,02 МиБ |
| ARMv7 — RB4011 | 23,91 МиБ | 60,90 МиБ |
| AMD64 — CHR x86-64 | 25,27 МиБ | 63,71 МиБ |

Это payload, без накладных расходов файловой системы и постоянного /data. ARM64 относительно локальной сборки с shell 0.3.3 уменьшен примерно на 0,94 МиБ. Не храните одновременно несколько распакованных root-dir на тесном NAND. APK содержит три образа, ARMv7 доступен отдельно.

Проверено 15 декабря 2026: unit/native Go, веб-тесты, реальный Hysteria2/TLS/Salamander TCP+UDP, VLESS/XHTTP TCP+UDP и связанный отказ процессов; два полных Linux-запуска с 40 переключениями, реальным veth/TUN/HTTPS/UDP, SIGKILL, полным диском и сохранённым /data. Проверены отдельные ошибки persistent mount/runtime. Отдельная третья загрузка подтвердила сохранность настроек после poweroff -fn без общего sync. Интерфейс проверен в браузере на 360 px; обе темы и диалоги без горизонтальной прокрутки. Android: 412 assertions, контроль вложенных образов и подпись прежним ключом. ARM-образы проверены кросс-компиляцией, ELF, manifests, SHA256 и отсутствием состояния; аппаратного прогона этой версии на каждой ARM-модели не было. Race detector не завершён из-за ошибки доступного C-toolchain; это не заменяется обычными тестами.

Архивы исходников включают лицензии и соответствующие исходники BusyBox/glibc, sing-box и Xray. Контрольные суммы всех файлов — SHA256SUMS.txt. Сборка и публикация не меняли рабочие роутеры, их сеть или серверы.


---

# Установка AxVPN 0.4.0 на MikroTik RouterOS

Схема: выбранный IPv4 TCP/UDP клиента → mark-routing → veth → TUN внутри AxVPN → выбранный профиль. WireGuard для этой схемы не нужен. В контейнере доступны VLESS/REALITY, XHTTP через Xray, Hysteria2 и другие поддержанные импортом протоколы.

Это инструкция для новой установки. На существующей установке сохраняйте её veth, адреса, mount и /data; повторять блок создания сети нельзя. Команды ниже не применялись к рабочей сети при подготовке документа. Тестировать сначала с одного отдельного клиента, имея доступ к роутеру другим устройством. Имена и адреса примера должны быть свободны.

## 1. Проверить роутер и выбрать образ

```routeros
/system/resource/print
/system/package/print
/system/device-mode/print
/container/print detail
/container/config/print
/disk/print detail
/ip/address/print
/ip/route/print
/ip/firewall/mangle/print
/ip/firewall/filter/print
/ip/firewall/nat/print
```

| architecture-name | Образ |
| --- | --- |
| arm64 | axvpn-0.4.0-arm64.tar.gz — в том числе hAP ax²/ax³, RB5009 |
| arm | axvpn-0.4.0-armv5.tar.gz — универсальный ARM32, в том числе hAP ax S |
| arm, подтверждённый ARMv7 | Дополнительно axvpn-0.4.0-armv7.tar.gz, например RB4011 |
| x86_64 / CHR 64 bit | axvpn-0.4.0-amd64.tar.gz |
| mipsbe, mmips, smips, tile, ppc, x86 32 bit | Эти образы не подходят |

Ориентироваться на architecture-name, не только торговое название: классический hEX S RB760iGS и новые ARM-модели различаются. Поддержка контейнеров самой прошивкой также обязательна. Это не обещание проверки каждой модели на каждой версии 7.12–7.25.

Сделайте backup/export и скачайте его на свой ПК; файл может содержать секреты, не публикуйте его. У hAP ax² всего 128 МБ NAND и нет USB: ARM64 rootfs примерно 58,2 МиБ, архив 22,2 МиБ. Нужен запас не менее 22 МиБ для состояния и свободного места. Архив и временный импорт размещайте в RAM, не рядом с rootfs на тесном NAND. Две версии на таком NAND одновременно не гарантируются. Для подготовки держите не менее 512 МиБ свободной RAM.

## 2. Пакет container и разрешения

Если container отсутствует, скачайте с [официального сайта MikroTik](https://mikrotik.com/download) **Extra packages строго для установленной версии RouterOS и её архитектуры**, извлеките только container-*.npk, загрузите через WinBox → Files и выполните штатную перезагрузку. Если пакет уже есть, второй NPK не нужен. Fetch встроен в RouterOS: отдельного пакета fetch.npk нет.

Разрешите контейнеры:

```routeros
/system/device-mode/update container=yes
```

Если `/system/device-mode/print` показывает `fetch: no` и поле поддерживается командой update, используйте вместо этого:

```routeros
/system/device-mode/update container=yes fetch=yes
```

Выполните физическое подтверждение способом и в срок, показанными RouterOS. Не удерживайте Reset, не запускайте сброс конфигурации. Программный reboot не заменяет требуемое подтверждение питания/кнопкой. Затем повторите проверки. Не обновляйте всю прошивку случайной командой ради установки контейнера.

## 3. RAM для импорта и runtime, постоянные данные

На версиях с `/disk type=tmpfs`:

```routeros
/disk/add type=tmpfs slot=axvpn-stage tmpfs-max-size=192M
/disk/add type=tmpfs slot=axvpn-run tmpfs-max-size=32M
/disk/print detail where slot~"axvpn"
```

Проверьте реальные mount-point: далее это `axvpn-stage` и `axvpn-run`. Если tmpfs недоступен, сначала выясните совместимость RouterOS/ROSE-storage для модели; обычная папка на NAND не заменяет RAM. На старых 7.x функции и синтаксис отличаются; команды современной версии нельзя считать проверенными на 7.12.

В WinBox → Files создайте постоянный каталог `axvpn-data`. Если на устройстве только `flash/` сохраняется после перезагрузки, используйте `flash/axvpn-data` и `flash/axvpn-root` вместо путей примера. Runtime /run должен быть в RAM; **/data — на постоянном диске**. Вместе сохраняются master.key и state.enc, также state.prev, если имеется. Начальный пароль чистой панели — `admin`, затем меняется в панели.

Запишите текущее значение tmpdir из `/container/config/print`, затем временно:

```routeros
/container/config/set tmpdir=axvpn-stage
```

Не импортируйте параллельно другие контейнеры: tmpdir — общая настройка. После импорта восстановите записанное значение.

## 4. Скачать образ с GitHub

[Релиз 0.4.0](https://github.com/NightAngelngh/axvpn/releases/tag/v0.4.0) содержит четыре образа, SHA256SUMS.txt, исходники и APK. На ПК проверьте SHA256. Не загружайте ZIP исходников как образ.

RouterOS иногда отклоняет заголовки github.com (`too big field size`). Следующий скрипт берёт **только публичный релиз 0.4.0** через API и скачивает выбранный файл с проверкой сертификата и размера. В первой строке замените архитектуру; весь блок вставляйте целиком:

```routeros
{
    :local image "axvpn-0.4.0-arm64.tar.gz"
    :local response [/tool/fetch url="https://api.github.com/repos/NightAngelngh/axvpn/releases/483298592/assets?per_page=100" check-certificate=yes output=user as-value]
    :local assets [:deserialize from=json value=($response->"data")]
    :local assetUrl ""
    :local expected 0
    :foreach asset in=$assets do={
        :if (($asset->"name") = $image) do={
            :set assetUrl ($asset->"url")
            :set expected ($asset->"size")
        }
    }
    :if ([:len $assetUrl] = 0) do={:error "Image missing from fixed release"}
    /tool/fetch url=$assetUrl http-header-field="Accept: application/octet-stream" check-certificate=yes dst-path=("axvpn-stage/" . $image)
    :if ([/file/get [find where name=("axvpn-stage/" . $image)] size] != $expected) do={:error "Image size mismatch"}
    :put "Downloaded; verify image-id after import"
}
```

Запрашивается отдельный endpoint assets без длинного текста описания: ответ помещается в лимит Fetch output=user. JSON `:deserialize` доступен не во всех старых версиях. Альтернатива для них: скачайте образ на ПК из релиза, проверьте SHA256 и загрузите через WinBox/SFTP прямо в `axvpn-stage/`. TLS-проверку не отключать. Проверка длины в скрипте не заменяет SHA256; image-id ожидается из images.json релиза.

## 5. Создать изолированный veth и запустить контейнер

Параметры примера: LAN `bridge`, LAN-адрес роутера `192.168.88.1`, административная сеть `192.168.88.0/24`; тестовый клиент `192.168.88.50/32`; контейнер `172.31.255.2/30`, его шлюз `172.31.255.1`; существующий корректный interface-list `WAN`. Замените их на свои. Адреса управления через VPN/другие LAN должны быть в исключениях шага 8.

```routeros
/interface/bridge/add name=br-axvpn comment="AxVPN manual"
/ip/address/add address=172.31.255.1/30 interface=br-axvpn comment="AxVPN manual"
/interface/veth/add name=veth-axvpn address=172.31.255.2/30 gateway=172.31.255.1 comment="AxVPN manual"
/interface/bridge/port/add bridge=br-axvpn interface=veth-axvpn comment="AxVPN manual"
/ip/firewall/nat/add chain=srcnat src-address=172.31.255.2 out-interface-list=WAN action=masquerade comment="AxVPN manual container NAT"
```

Не добавляйте br-axvpn в доверенную LAN list. Уже существующее подходящее WAN masquerade может сделать отдельный NAT избыточным. Исходящий трафик **самого контейнера** должен оставаться в main, без маркировки обратно в контейнер.

Mount и импорт для нового синтаксиса с `list` / `mountlists` (на CHR 7.22rc4 проверено):

```routeros
/container/mounts/add list=axvpn-data src=axvpn-data dst=/data
/container/mounts/add list=axvpn-data src=axvpn-run dst=/run
/container/add name=axvpn file=axvpn-stage/axvpn-0.4.0-arm64.tar.gz interface=veth-axvpn root-dir=axvpn-root mountlists=axvpn-data dns=1.1.1.1 logging=yes start-on-boot=yes
```

В строке file выберите свой образ. Для старого синтаксиса с `name` / `mounts` используйте **вместо трёх строк выше**:

```routeros
/container/mounts/add name=axvpn-data src=axvpn-data dst=/data
/container/mounts/add name=axvpn-run src=axvpn-run dst=/run
/container/add name=axvpn file=axvpn-stage/axvpn-0.4.0-arm64.tar.gz interface=veth-axvpn root-dir=axvpn-root mounts=axvpn-data,axvpn-run dns=1.1.1.1 logging=yes start-on-boot=yes
```

Если старая версия не поддерживает `name=` у /container/add, опустите это поле и далее выбирайте запись по `interface=veth-axvpn`; не подставляйте номер чужого контейнера. Подсказка `?` на роутере определяет доступный синтаксис, не номер из этой инструкции.

Дождитесь окончания extracting, затем:

```routeros
/container/print detail
/container/start [find where interface=veth-axvpn]
/log/print where topics~"container"
```

Не запускайте две версии с одним veth и /data одновременно. В образе нет shell, команды `/bin/sh`, `apt`, `ip` внутри него не предусмотрены. Если ядро сообщает отсутствие /dev/net/tun или запрет TUNSETIFF, такая прошивка/модель не подтверждает работу IP-шлюза: не включать policy routing. mark-routing не превращает SOCKS в шлюз.

После распаковки восстановите прежний tmpdir. Staging tmpfs и архив больше не нужны; **runtime axvpn-run оставьте**, как и постоянные /data и root-dir.

## 6. Firewall и панель 7070

Вставьте правила ниже в нужное место **до FastTrack и общих drop**, сохранив обязательные ограничения своей сети. Ни один шаблон не может угадать существующие ACL. Не отключайте весь firewall. Новые правила разрешают только заданные адреса; управление роутером из контейнера не открывается.

```routeros
/ip/firewall/filter/add chain=forward src-address=172.31.255.2 out-interface-list=WAN action=accept comment="AxVPN manual outbound"
/ip/firewall/filter/add chain=forward dst-address=172.31.255.2 connection-state=established,related action=accept comment="AxVPN manual return"
/ip/firewall/filter/add chain=forward src-address=192.168.88.0/24 dst-address=172.31.255.2 protocol=tcp dst-port=7070 action=accept comment="AxVPN manual panel"
/ip/firewall/filter/add chain=forward in-interface=br-axvpn connection-state=new action=drop comment="AxVPN manual isolate LAN"
/ip/firewall/filter/add chain=input in-interface=br-axvpn connection-state=new action=drop comment="AxVPN manual isolate router"
```

Для `http://192.168.88.1:7070` дополнительно:

```routeros
/ip/firewall/nat/add chain=dstnat src-address=192.168.88.0/24 dst-address=192.168.88.1 protocol=tcp dst-port=7070 action=dst-nat to-addresses=172.31.255.2 to-ports=7070 comment="AxVPN manual panel"
```

src-address — сеть администраторов, **не адрес самого роутера**. Другой вариант — прямой `http://172.31.255.2:7070` при разрешённом доступе. Панель не публикуйте на внешнем IP без отдельной защиты. Войдите с admin, поменяйте пароль, импортируйте подписку, выберите профиль и проверьте HTTPS через канал. Ни один клиент пока не перенаправлен.

## 7. RU_BLOCK: готовый импорт и безопасное обновление

Здесь RU_BLOCK — IPv4-сети страны RU, **не реестр заблокированных сайтов**. Снимок ScanSearch, скачанный 09.12.2026, содержит **11494** IPv4-сетей без агрегации; геопривязка выделения адреса не гарантирует фактическое расположение сервера. Источник: [ScanSearch](https://scansearch.net/ru/resources/ip-ranges/ru/) — тот же источник, что в Android-мастере. Количество может меняться при обновлении базы. В 13 CIDR адрес приведён к сетевому, как в Android Net4; список таких нормализаций записан в RU_BLOCK.json.

Скачайте из релиза RU_BLOCK.rsc и RU_BLOCK.json. Сверьте SHA256 по SHA256SUMS-NETWORK.txt на ПК и загрузите `.rsc` через Files. Это наш сгенерированный импорт числовых CIDR; скрипты стороннего сайта не исполняются. Сам импорт **не меняет маршруты** и останавливается, если RU_BLOCK уже существует.

Можно скачать прямо на RouterOS через API, без длинных заголовков github.com. Блок целиком проверяет размер перед импортом (HTTPS не заменяет сверку SHA256 на ПК):

```routeros
{
    /tool/fetch url="https://api.github.com/repos/NightAngelngh/axvpn/releases/assets/855696404" http-header-field="Accept: application/octet-stream" check-certificate=yes dst-path=RU_BLOCK.rsc
    :if ([/file/get [find where name="RU_BLOCK.rsc"] size] != 1272312) do={:error "RU_BLOCK file size mismatch"}
    /import file-name=RU_BLOCK.rsc
    /ip/firewall/address-list/print count-only where list=RU_BLOCK
}
```

Если файл уже загружен с ПК, достаточно `/import file-name=RU_BLOCK.rsc`. После успешной проверки количества `.rsc` можно удалить из Files; записи address-list останутся в конфигурации. Повторно импортировать существующий список не нужно.

Ожидается **11494**. Если импорт неполон, не включайте правила. Если RU_BLOCK уже есть и используется другой системой, не удаляйте его: используйте существующий список либо создайте отдельный с другим именем.

Для обновления на ПК нужны Python 3.10+ и scripts/make_ru_block.py из репозитория:

```powershell
python scripts/make_ru_block.py --list RU_BLOCK_NEW --output RU_BLOCK_NEW.rsc
```

Генератор проверяет HTTPS, лимит 4 МиБ, тайм-аут, числовые публичные IPv4 CIDR и отсутствие служебных диапазонов, нормализует сетевые адреса как Android-мастер, удаляет точные дубликаты, **не агрегирует** и не заменяет источник другим. Полученные `.rsc`, `.json` сохраняются рядом. При ошибке старый список не меняется. Новый список импортируется под новым именем; количество сверяется с JSON, и только после этого selector шага 8 переводится на него. Старый список удаляется вручную лишь когда больше нигде не используется. Планировщик/частые загрузки автоматически не создаются.

## 8. mark-routing: сначала одно тестовое устройство

Таблица имеет резервный blackhole при исчезновении основного маршрута. Дополнительно нужен запрет возврата пакетов с исходным адресом клиента из контейнера: без него при остановке ядра пакет может вернуться в main и выйти напрямую. Правило ставится **раньше outbound/established/FastTrack**.

```routeros
/routing/table/add name=axvpn-manual fib
/ip/route/add dst-address=0.0.0.0/0 gateway=172.31.255.2@main routing-table=axvpn-manual distance=1 comment="AxVPN manual route"
/ip/route/add blackhole dst-address=0.0.0.0/0 routing-table=axvpn-manual distance=254 comment="AxVPN manual block"
/ip/firewall/filter/add chain=forward in-interface=br-axvpn src-address=192.168.88.50/32 action=drop comment="AxVPN manual loop guard"
```

Создайте исключения. Добавьте сюда **все свои LAN, сети управления, VPN управления и используемые публичные адреса администрирования**, если они не покрыты этим примером. Документационные/служебные диапазоны также исключены. Публичные адреса серверов VPN/туннелей управления при необходимости добавьте отдельными /32 в AXVPN_BYPASS.

```routeros
/ip/firewall/address-list/add list=AXVPN_BYPASS address=0.0.0.0/8
/ip/firewall/address-list/add list=AXVPN_BYPASS address=10.0.0.0/8
/ip/firewall/address-list/add list=AXVPN_BYPASS address=100.64.0.0/10
/ip/firewall/address-list/add list=AXVPN_BYPASS address=127.0.0.0/8
/ip/firewall/address-list/add list=AXVPN_BYPASS address=169.254.0.0/16
/ip/firewall/address-list/add list=AXVPN_BYPASS address=172.16.0.0/12
/ip/firewall/address-list/add list=AXVPN_BYPASS address=192.0.0.0/24
/ip/firewall/address-list/add list=AXVPN_BYPASS address=192.0.2.0/24
/ip/firewall/address-list/add list=AXVPN_BYPASS address=192.88.99.0/24
/ip/firewall/address-list/add list=AXVPN_BYPASS address=192.168.0.0/16
/ip/firewall/address-list/add list=AXVPN_BYPASS address=198.18.0.0/15
/ip/firewall/address-list/add list=AXVPN_BYPASS address=198.51.100.0/24
/ip/firewall/address-list/add list=AXVPN_BYPASS address=203.0.113.0/24
/ip/firewall/address-list/add list=AXVPN_BYPASS address=224.0.0.0/4
/ip/firewall/address-list/add list=AXVPN_BYPASS address=240.0.0.0/4
/ip/firewall/mangle/add chain=AXVPN_MANUAL dst-address-type=local action=return comment="AxVPN manual bypass router"
/ip/firewall/mangle/add chain=AXVPN_MANUAL dst-address-list=AXVPN_BYPASS action=return comment="AxVPN manual bypass networks"
/ip/firewall/mangle/add chain=AXVPN_MANUAL protocol=tcp connection-state=new connection-mark=no-mark action=mark-connection new-connection-mark=axvpn-manual passthrough=yes comment="AxVPN manual TCP"
/ip/firewall/mangle/add chain=AXVPN_MANUAL protocol=udp connection-state=new connection-mark=no-mark action=mark-connection new-connection-mark=axvpn-manual passthrough=yes comment="AxVPN manual UDP"
/ip/firewall/mangle/add chain=AXVPN_MANUAL connection-mark=axvpn-manual action=mark-routing new-routing-mark=axvpn-manual passthrough=no comment="AxVPN manual routing"
/ip/firewall/mangle/add chain=prerouting in-interface=bridge src-address=192.168.88.50/32 dst-address-type=!local dst-address-list=RU_BLOCK action=jump jump-target=AXVPN_MANUAL disabled=yes comment="AxVPN manual selector"
```

Поместите selector **до других правил маркировки данного клиента**. Не маркируется output роутера или входящий br-axvpn. При существующем PCC/других connection marks согласуйте политику: этот пример не перезаписывает чужие connection marks.

FastTrack работает с main и не должен ускорять выбранные VPN-соединения. До FastTrack и общих drop добавьте, после необходимых ACL:

```routeros
/ip/firewall/filter/add chain=forward connection-state=established,related connection-mark=axvpn-manual action=accept comment="AxVPN manual no FastTrack"
/ip/firewall/filter/add chain=forward in-interface=bridge src-address=192.168.88.50/32 out-interface=br-axvpn connection-state=new connection-mark=axvpn-manual action=accept comment="AxVPN manual client to container"
```

Если соединения уже FastTracked, закройте их на тестовом клиенте и создайте новые. Всю таблицу connection tracking очищать не нужно. Перед включением выполните правило MSS из шага 9. После проверки порядка правил, HTTPS выбранного профиля и числа записей:

```routeros
{
    :if ([/ip/firewall/address-list/print count-only where list=RU_BLOCK] != 11494) do={:error "Check RU_BLOCK snapshot count first"}
    /ip/firewall/mangle/enable [find where comment="AxVPN manual selector"]
    /ip/firewall/mangle/print stats where comment~"AxVPN manual"
}
```

Получилось **RU_BLOCK → контейнер, остальное → обычная маршрутизация**. Чтобы инвертировать, сначала выключите selector и затем:

```routeros
/ip/firewall/mangle/disable [find where comment="AxVPN manual selector"]
/ip/firewall/mangle/set [find where comment="AxVPN manual selector"] dst-address-list=!RU_BLOCK
/ip/firewall/mangle/enable [find where comment="AxVPN manual selector"]
```

Это **не RU_BLOCK → контейнер, RU_BLOCK → обычная маршрутизация**. Для всего публичного TCP/UDP клиента уберите проверку списка: `dst-address-list=""` у selector; исключения AXVPN_BYPASS сохранятся. После изменения режима создавайте новые соединения. При обновлении списка замените RU_BLOCK в selector на проверенный RU_BLOCK_NEW, с `!` для инверсии.

Возврат выбранного клиента к обычной маршрутизации:

```routeros
/ip/firewall/mangle/disable [find where comment="AxVPN manual selector"]
```

Это явный переход в обычный выход, а не блокировка. Для блокировки вместо этого добавьте адресный drop для тестового клиента выше FastTrack. Нельзя менять scope на всю LAN, забыв одновременно изменить loop guard и client-to-container правило.

## 9. MSS и MTU

TUN AxVPN использует **MTU 1400**. Для IPv4 TCP при обычных заголовках MSS = MTU − 40 = **1360**. Ограничьте SYN/SYN-ACK в обе стороны по connection mark; правило не увеличивает уже меньший MSS:

```routeros
/ip/firewall/mangle/add chain=forward connection-mark=axvpn-manual protocol=tcp tcp-flags=syn tcp-mss=1361-65535 action=change-mss new-mss=1360 passthrough=yes comment="AxVPN manual MSS 1360"
```

Правило должно стоять до возможных завершающих правил mangle forward; эти соединения исключены из FastTrack выше. Уменьшать MTU всей LAN/bridge/WAN для этого не нужно.

Для отдельного обычного VPN-интерфейса, у которого RouterOS знает правильный MTU, возможна альтернатива `new-mss=clamp-to-pmtu`. Для veth с MTU 1500 RouterOS не видит внутренний TUN 1400, поэтому один clamp на veth может оставить слишком большой MSS. В данной схеме выбран фиксированный 1360. Если измеренный реальный внутренний MTU меньше, уменьшите MSS соответственно: например 1360 → MSS 1320; это пример расчёта, не обязательное значение для всех VPN.

MSS касается только TCP. Он не уменьшает UDP/QUIC/Hysteria2 и не заменяет исправный PMTUD. ICMP-проверка RouterOS и доступность TCP-порта не доказывают HTTPS через VPN. Через TUN обслуживаются TCP/UDP; произвольный IP/ICMP шлюз не обещается. IPv6 этой IPv4-политикой не перенаправляется; при разрешённом IPv6 LAN он может выходить обычным маршрутом. Отдельное ограничение IPv6 делайте адресно, без отключения IPv6 всего роутера. «Нет IPv6» у профиля означает отсутствие IPv6-пути к его серверу, а не исправление IPv6-политики клиентов.

## Обновление установленного контейнера

Сохраните текущие mount /data и /run, veth, DNS/env и start-on-boot. На достаточном диске импортируйте новую версию в отдельный root-dir с start-on-boot=no, сверяйте image-id с images.json. Остановите старую, убедитесь, что она остановлена, затем запускайте новую с теми же mount и veth. Проверьте панель, подписки и выбранный выход. Старую оставьте остановленной для отката; одновременно запускать их нельзя. При проблеме остановите новую и запустите старую. Не удаляйте master.key/state.enc и не создавайте заново сеть.

На hAP ax² двух rootfs может не поместиться: сначала резервная копия /data на ПК с ключом, затем отдельный план замены с учётом свободного диска. Не удаляйте работающий контейнер по универсальному one-liner.

## Проверка и источники

Ранее 0.3.2 был запущен на CHR RouterOS 7.22rc4: сохранены источник, 36 профилей, выбранный выход и режим отказа; подтверждён health.code=ipv6_unavailable. Сетевые примеры этой инструкции на рабочем CHR не применялись. На CHR дополнительно проверены Fetch списка assets и :deserialize JSON из команды скачивания, без изменения маршрутов. Синтаксис и порядок правил сверены с документацией; это не испытание всей сетевой схемы на каждой модели.

- [VETH, MikroTik](https://manual.mikrotik.com/docs/containers/veth/) — адрес/gateway относятся к контейнеру.
- [Mangle, MikroTik](https://manual.mikrotik.com/docs/cli-reference/ip/firewall/mangle/) — mark-routing, change-mss и clamp-to-pmtu.
- [Packet Flow / FastTrack, MikroTik](https://manual.mikrotik.com/docs/firewall-and-quality-of-service/packet-flow-in-routeros/) — FastTrack обходит policy routing не из main.
- [ScanSearch — IPv4-сети RU](https://scansearch.net/ru/resources/ip-ranges/ru/) — числовой список, как в Android-мастере.


Для 0.4.0 обязательно назначить отдельный постоянный mount в /data и RAM mount в /run. Без них VPN не активируется, причина видна в панели. В образ добавлен /bin/sh: команда /container/shell <name> открывает диагностическую оболочку. Доступны ip, ps, netstat, wget и nslookup; пакетного менеджера нет. Встроенная кнопка «Копия» создаёт зашифрованный переносимый .axb, «Диагностика» показывает состояние guard/TUN и свободное место. После восстановления .axb требуется ручной выбор выхода.

