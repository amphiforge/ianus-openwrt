# Ianus — VPN на роутере с OpenWrt

**Один профиль AmneziaWG для всей домашней сети.** Настройте VPN один раз. Телевизору, телефону и ноутбуку отдельные VPN-приложения не нужны.

[v1.0.1 · Предрелиз](https://github.com/amphiforge/ianus-openwrt/releases/tag/v1.0.1) · [Подойдёт ли мой роутер?](#подойдёт-ли-мой-роутер) · [Сборка и прошивка с ИИ-агентом](docs/agent-quickstart.md) · [Настройка VPN](#как-подключить-amneziawg-через-luci) · [English](#english)

## Преимущества

- **Простая настройка.** После установки прошивки загрузите профиль AmneziaWG и включите VPN.
- **VPN без списков сайтов.** [Российские IP](#раздельная-маршрутизация-и-резервные-профили) — напрямую, остальные — через VPN. Не нужно вручную добавлять сайты и приложения.
- **Бесперебойность.** Добавьте резервный VPN-сервер. Если основной откажет, Ianus автоматически попробует подключиться к резервному.
- **Без лишних смен IP-адреса.** Ianus не переключается между работающими VPN-серверами. Даже если основной восстановится, вы останетесь на резервном, пока он работает.
- **Легковесный.** [От 128 МБ ОЗУ](#сколько-памяти-остаётся-на-роутере).

При сбое VPN трафик IPv4 может временно идти напрямую. IPv6 может обходить VPN и при исправном туннеле.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/ianus-settings-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/ianus-settings-light.png">
  <img alt="Настройки Ianus в LuCI с двумя профилями AmneziaWG" src="docs/images/ianus-settings-light.png">
</picture>

## Подойдёт ли мой роутер?

Список моделей расширяем по вашим запросам.

**Нужна прошивка?** [Напишите нам](#контакты). Укажите производителя, модель, аппаратную версию и регион (если есть). Мы проверим, поддерживает ли OpenWrt ваш роутер, и по возможности соберём для него прошивку с Ianus.

**Хотите собрать сами?** Найдите свою модель и аппаратную версию в [каталоге OpenWrt](https://firmware-selector.openwrt.org/). Затем клонируйте репозиторий и выполните `scripts/build --list`. Если вашей модели в списке Ianus нет, сборку нужно адаптировать под неё.

| Роутер | Сборка | Установка |
| --- | --- | --- |
| TP-Link Archer AX55 EU v1 | [Инструкция](#сборка-и-проверка) | [Условия установки](docs/ax55-operator.md#установка-и-возврат) |
| TP-Link Archer C6U EU v1 | [Инструкция](openwrt/targets/vnext/tp-link/archer-c6u-v1/README.md) | Только C6U EU v1. У Archer C6 другой профиль |
| Cudy M3000 EU2.0 | [Инструкция](openwrt/targets/vnext/cudy/m3000-v1/README.md) | Только Realtek RTL8221B и штатный U-Boot |
| Netcraze Ultra NC-1812 | [Инструкция](openwrt/targets/vnext/netcraze/nc-1812/README.md) | NAND Fudan FM25G02B. В профиле есть USB/LTE для модемов CDC Ethernet |

Все четыре образа `sysupgrade` подходят только для обновления совместимой версии OpenWrt. Через заводскую веб-панель их устанавливать нельзя. [Готовые образы 1.0.1 для тестирования](https://github.com/amphiforge/ianus-openwrt/releases/tag/v1.0.1) прошли офлайн-проверку. Проверка на устройствах ещё предстоит.

**Хотите поручить работу ИИ-агенту?** Скопируйте запрос для [сборки из исходников](docs/agent-quickstart.md#1-сборка) или сразу для [прошивки готовым образом](docs/agent-quickstart.md#2-прошивка). Перенос файла на роутер и саму прошивку вы подтверждаете отдельно.

## Как подключить AmneziaWG через LuCI

> [!WARNING]
> После чистой установки имя администратора — `root`, начальный пароль совпадает с именем. Прошивка не требует немедленной смены. Пока пароль общий, любой с доступом к форме входа может управлять роутером.
>
> Для первого входа подключите один компьютер кабелем к изолированной LAN и откройте LuCI по адресу шлюза, полученному по DHCP. Рекомендуем сменить пароль на уникальный до подключения WAN, USB-модема и других клиентов.

После настройки доступа подключите WAN и проверьте, что интернет работает.

Файл профиля содержит закрытый ключ. Для импорта [откройте LuCI по HTTPS в доверенной локальной сети](docs/ax55-operator.md#проверка-luci).

1. В LuCI откройте **Services → Ianus → Add profile**.
2. Выберите файл AmneziaWG `.conf` и нажмите **Save**.
3. Нажмите **Turn on VPN**, затем **Refresh status**. Проверьте, что появились **AWG connected** и имя активного профиля.

Чтобы добавить резерв, повторите шаги 1 и 2 с другим профилем. Сохранение второго профиля не переключает действующее соединение.

## Раздельная маршрутизация и резервные профили

**Как направить трафик на российские IP напрямую, а остальное через VPN?** Выборочный VPN для IPv4 уже настроен. RU — это российские сети из [встроенного списка](vnext/datasets/ru-ipv4.txt). Ianus сверяет с ним IP-адрес, поэтому новое приложение на телевизоре не нужно добавлять вручную. Даже сайт в зоне `.ru` может открываться через VPN, если его адреса нет в списке.

В **Network policy** можно задать исключения для адресов и подсетей. Настройки DNS по доменам меняют только выбор DNS-сервера. [Правила IPv4 и DNS](docs/architecture.md#политика-ipv4)

**Как работает автопереключение при сбое VPN?** Если интернет работает и Ianus подтвердил сбой туннеля, он сначала пытается восстановить текущее подключение, затем по очереди пробует запасные профили. Можно сохранить до 32 профилей. Одновременно работает один. После перезагрузки с включённым VPN Ianus снова начинает с первого профиля в списке. [Порядок подключения](docs/architecture.md#сохранение-и-применение)

**Что будет, когда основной сервер снова заработает?** Ianus останется на резервном, пока тот работает. Даже на одном сервере VPN-провайдер может изменить внешний IP. Тогда сайт может определить другую страну.

**Что означает Temporary direct routing?** VPN включён в настройках, но роутер временно отправляет IPv4 напрямую и продолжает искать рабочий профиль. Блокировки трафика при отказе VPN (kill switch) нет. После восстановления откройте **Connection details** и посмотрите результат последнего возврата к VPN.

> Мы не поддерживаем использование Ianus для обхода блокировок Роскомнадзора (РКН).

## Сколько памяти остаётся на роутере

**TP-Link Archer C6U RU v1.0 с 128 МБ ОЗУ.** Проверили Ianus 1.0.0 с двумя профилями AmneziaWG. За 15 минут с одного компьютера скачали через VPN 150 МБ в три потока. В среднем оставалось доступно **27 % памяти, которую видит OpenWrt**. В отдельном тесте Ianus автоматически переключился на резервный VPN-сервер.

**TP-Link Archer AX55 v1.** Во время загрузки через AmneziaWG оставалось доступно в среднем **около 220 МиБ из 430 МиБ**, которые видит OpenWrt. С одним профилем и одним проводным клиентом провели по три загрузки длительностью около 20 секунд на скоростях 4 и 24 Мбит/с.

На обоих роутерах измеряли доступную память всей системы (`MemAvailable`). Замеры относятся к предыдущей версии. Для других роутеров [проверьте совместимость модели и аппаратной версии](#подойдёт-ли-мой-роутер).

## English

Ianus is an **AmneziaWG VPN client for your OpenWrt home router** with IPv4 split tunneling and automatic VPN failover. The [v1.0.1 pre-release](https://github.com/amphiforge/ianus-openwrt/releases/tag/v1.0.1) includes source code and test images. After installing the firmware, import your AmneziaWG `.conf` file in LuCI and turn on the VPN. By default, destinations in the bundled list of Russian IPv4 ranges bypass the VPN. Other internet IPv4 traffic uses the tunnel while connected.

When Ianus detects a tunnel failure while the internet connection is up, it retries the active profile before trying backups in order. It stays on a working backup when the primary server returns. If all profiles fail, IPv4 traffic may go directly through the ISP while Ianus retries. OpenWrt handles IPv6 separately, so IPv6 may bypass the VPN. **No kill switch.**

> We do not endorse using Ianus to bypass blocks imposed by Roskomnadzor (RKN).

**Lightweight.** We tested Ianus 1.0.0 on a TP-Link Archer C6U RU v1.0 with **128 MB of RAM**. During three simultaneous HTTPS downloads through AmneziaWG, [27% of system memory](#сколько-памяти-остаётся-на-роутере) remained available on average. Automatic VPN failover also worked in a separate test.

**Will Ianus work on my router?** We consider new models on request. [Contact us](#контакты) with the manufacturer, model, hardware revision and region if listed. We can check OpenWrt support and build firmware with Ianus for your router where feasible.

**Building it yourself?** Look up the exact model and revision in the [OpenWrt Firmware Selector](https://firmware-selector.openwrt.org/), then run `scripts/build --list` in your clone. If your model is missing from the Ianus list, you will need to adapt the build for it.

Ianus 1.0.1 includes [Linux ARM64 build instructions](#сборка-и-проверка) for **TP-Link Archer AX55 EU v1**, **TP-Link Archer C6U EU v1**, **Cudy M3000 EU2.0** (RTL8221B with stock U-Boot only) and **Netcraze Ultra NC-1812** (Fudan FM25G02B NAND, USB/LTE via CDC Ethernet). The recipes target compatible OpenWrt installations only. Check the [AX55 installation prerequisites](docs/ax55-operator.md#установка-и-возврат). Hardware tests for the 1.0.1 images are pending.

**[Before installation](#4-проверьте-образ-перед-установкой).** The 1.0.1 images are unsigned. Always check the full offline verification result, file size in bytes and SHA‑256 against your build record or the official release. A checksum cannot identify the publisher. For signed releases, also verify the signature with a trusted key. Confirm the exact upgrade path and run the device's native compatibility check without Force.

**First login after a clean install.** The administrator is `root` and the initial password matches the username. Anyone who can reach the login page can use this shared password. The router does not force a change. We recommend using an isolated wired LAN and setting a unique password before connecting the WAN, a USB modem or other clients.

## Сборка и проверка

[Быстрый старт с ИИ-агентом](docs/agent-quickstart.md) · [Как проверить другую модель](#подойдёт-ли-мой-роутер)

**AX55 EU v1.** Установка начинается с проверенного OpenWrt PR #25153 initramfs. Нужны SHA‑256 и размер образа из доверенного источника. Если доступна только штатная панель TP-Link, сначала изучите [условия установки и возврата](docs/ax55-operator.md#установка-и-возврат). После установки со сбросом LuCI доступен по `http://192.168.77.1/` через LAN.

**C6U EU v1.** [Испытания с 128 МБ ОЗУ](#сколько-памяти-остаётся-на-роутере) проходили на C6U RU v1.0. Рецепт здесь предназначен для EU v1. При переходе между разными версиями OpenWrt проверьте совместимость сетевых настроек.

**Cudy M3000 EU2.0.** Проверьте тип сетевого чипа и разметку загрузчика. Одного обозначения R37 недостаточно. Для YT8821 и `ubootmod` этот образ не подходит.

**Netcraze Ultra NC-1812.** Профиль на OpenWrt 25.12.6 рассчитан на NAND Fudan FM25G02B. Проверьте, что ваш USB-модем поддерживает режим CDC Ethernet. Совместимость с конкретной моделью модема требует отдельной проверки.

До записи сохраните резервную копию и проверьте способ восстановления своей модели. Перенос настроек между версиями требует отдельной проверки. Во всех четырёх профилях отсутствуют служба удалённой поддержки и дополнительное правило Ianus для ограничения TCP MSS.

### 1. Клонируйте репозиторий и выберите модель

Если Git ещё не установлен, на Ubuntu выполните `sudo apt-get install git`.

```sh
git clone https://github.com/amphiforge/ianus-openwrt.git &&
cd ianus-openwrt &&
git switch --detach v1.0.1 &&
scripts/build --list
```

Сверьте модель, регион и аппаратную ревизию с наклейкой роутера.

| Модель | Цель сборки | Образ |
| --- | --- | --- |
| TP-Link Archer AX55 EU v1 | `ax55-eu-v1` | `sysupgrade.bin` |
| TP-Link Archer C6U EU v1 | `c6u-eu-v1` | `sysupgrade.bin` |
| Cudy M3000 EU2.0, RTL8221B, штатный U-Boot | `m3000-v1` | `sysupgrade.bin` |
| Netcraze Ultra NC-1812, FM25G02B, USB/LTE | `nc-1812` | `sysupgrade.bin` |

### 2. Подготовьте окружение при необходимости

Для всех четырёх моделей нужны Linux ARM64 (`aarch64`), интернет и обычная учётная запись. Используйте файловую систему с учётом регистра и пути без пробелов. Сборщик скачивает исходники OpenWrt и собирает компилятор, ядро и пакеты.

Команда `scripts/build <цель> --preflight` проверяет платформу, наличие основных инструментов и путь результата. Подставьте цель из таблицы, например `scripts/build nc-1812 --preflight`. Если зависимости уже установлены, переходите к сборке. На Ubuntu 24.04 ARM64 их можно установить следующими командами.

```sh
sudo apt-get update &&
sudo apt-get install -y build-essential clang flex bison gawk gettext git \
  libncurses-dev libssl-dev openssl python3 python3-setuptools rsync unzip zlib1g-dev \
  file wget quilt patch cmake ninja-build device-tree-compiler squashfs-tools \
  libelf-dev zstd ca-certificates ccache curl libgmp-dev libmpc-dev libmpfr-dev \
  xz-utils subversion time perl pkg-config
```

### 3. Соберите образ

Выберите команду для своей модели и запустите её под обычным пользователем.

| Модель | Сборка с проверкой | Повторная проверка готового каталога |
| --- | --- | --- |
| Archer AX55 EU v1 | `scripts/build ax55-eu-v1` | `python3 scripts/verify-ax55.py DIR/output` |
| Archer C6U EU v1 | `scripts/build c6u-eu-v1` | `python3 scripts/verify-c6u.py DIR/output` |
| Cudy M3000 EU2.0 | `scripts/build m3000-v1` | `python3 scripts/verify-m3000.py DIR/output` |
| Netcraze Ultra NC-1812 | `scripts/build nc-1812` | `python3 scripts/verify-nc1812.py DIR/output` |

Команда запускает хостовые тесты, собирает прошивку и проверяет образ офлайн.
При успехе она выводит имя файла, его SHA‑256 и путь к каталогу результата.
По умолчанию образ `*-sysupgrade.bin`, манифест пакетов и `SHA256SUMS`
находятся в `.work/builds/<цель>/<хеш-коммита>/output/`.
В архиве без Git вместо хеша используется `source`. Сборщик читает исходники из рабочего дерева.

<details>
<summary>Параллельная сборка, кеш и дополнительные проверки</summary>

По умолчанию используется одно задание. Увеличьте параллелизм через `--jobs N`. Для новой сборки той же ревизии укажите новый каталог через `--work-dir DIR`. Команда создаст в нём `buildroot/` и `output/`. Для повторной офлайн-проверки подставьте в команду из правой колонки путь к своему каталогу вместо `DIR`.

Для подготовки без компиляции запустите скрипт нужной модели с параметрами `--prepare-only BUILD_DIR OUTPUT_DIR`. Доступны `scripts/build-ax55`, `scripts/build-c6u`, `scripts/build-m3000` и `scripts/build-nc1812`. `IANUS_OPENWRT_MIRROR_DIR` может указывать на каталог с Git-зеркалами `openwrt`, `packages`, `luci`, `routing`, `telephony` и `video`. `IANUS_DL_CACHE` может указывать на каталог кеша исходных архивов. Для сборки без сети требуются все закреплённые версии и архивы.

Для проверки исходников без сборки прошивки нужны Bash, Python 3.11 или новее и утилита OpenSSL с поддержкой SHA-512 crypt. Запустите `python3 scripts/check-release.py`. Хостовые тесты используют `cc`, CMake и закреплённый Jansson с патчем. Для офлайн-проверки образа нужны Python 3.11+, `dtc` и `fdtget` из `device-tree-compiler`, а также `unsquashfs` из `squashfs-tools`.

Сборщик использует закреплённые исходники OpenWrt и его feeds. Офлайн-проверка сверяет конкретный образ и файловый состав. Испытания установки, интерфейса и реального трафика относятся к конкретному образу и аппаратной ревизии. Их результаты фиксируются отдельно. [Профиль AX55](openwrt/targets/vnext/tp-link/archer-ax55-v1/README.md)

</details>

### 4. Проверьте образ перед установкой

Отсоединённая подпись необязательна для собственных и публичных сборок всех четырёх моделей. Образы 1.0.1 и файл `SHA256SUMS` не подписаны. По SHA‑256 можно проверить совпадение файла с эталоном. Подлинность издателя эта сумма не подтверждает.

1. Возьмите SHA‑256 и размер **всего файла sysupgrade в байтах** из квитанции своей сборки или из официального описания выпуска для вашей модели и ревизии.
2. Для полной офлайн-проверки сохраните весь каталог `output/`. Запустите верификатор своей модели из таблицы выше с параметром `--image-sha256 SHA256`, подставив ожидаемую сумму. Если вы получили готовый образ без каталога сборки, запросите у поставщика квитанцию полной проверки именно этого файла. Убедитесь, что результат — `PASS`, а `image_sha256` и `image_bytes` совпадают и с файлом, и с эталоном.
3. Если выпуск подписан, дополнительно проверьте подпись по доверенному ключу. При отсутствии заявленной подписи, неизвестном ключе или ошибке проверки остановитесь. [Проверка Ed25519 на AX55](docs/ax55-operator.md#проверка-образа-на-компьютере)
4. Убедитесь, что для вашей аппаратной ревизии разрешён переход с текущей версии на выбранный образ. До записи выполните штатную проверку `sysupgrade -T` на устройстве с параметрами этого перехода. При неизвестном или неподдержанном переходе, повреждении файла, предупреждении или отказе остановитесь. Не используйте **Force** (`-F`).

> [!WARNING]
> При обновлении через `sysupgrade -n` текущие настройки будут сброшены. Сохраните резервную копию, проверьте способ входа после перезапуска и порядок восстановления. На каждую запись получите отдельное явное согласие владельца.

## Установка и справка

- [Установка и ручная проверка AX55](docs/ax55-operator.md) — вход в LuCI, профили, смена маршрута и восстановление доступа.
- [Устройство Ianus](docs/architecture.md) — границы компонентов, поведение сети и ответственность за проверку.
- [Происхождение исходников и образа](docs/provenance.md) — публичный тег, закреплённые входы и границы проверки.
- [Лицензии](docs/licensing.md) — лицензия Ianus и условия распространения сторонних компонентов.
- [Инструкции для агентов](AGENTS.md) — действия в репозитории и границы работы с устройством.

## Контакты

По вопросам об Ianus пишите на <level_van8a@icloud.com>.

Для проверки совместимости достаточно переписать данные модели с наклейки, например `TP-Link Archer AX55 (EU), Ver. 1.0`. Не присылайте фото наклейки, серийный номер, MAC-адрес, файлы `.conf`, ключи и пароли.
