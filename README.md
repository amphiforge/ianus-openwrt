# Ianus — VPN на роутере с OpenWrt

**Один профиль AmneziaWG для всей домашней сети.** Настройте VPN один раз. Телевизору, телефону и ноутбуку отдельные VPN-приложения не нужны.

`v1.0.0` · Только исходники · [Подойдёт ли мой роутер?](#подойдёт-ли-мой-роутер) · [Настройка VPN](#как-подключить-amneziawg-через-luci) · [English](#english)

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

## Назначение проекта

Главная цель Ianus — помочь гражданам России пользоваться онлайн-сервисами, которые сами ограничивают им доступ.

Мы не поддерживаем использование Ianus для обхода блокировок Роскомнадзора (РКН).

## Подойдёт ли мой роутер?

Список моделей расширяем по вашим запросам.

**Нужна прошивка?** [Напишите нам](#контакты). Укажите производителя, модель, аппаратную версию и регион (если есть). Мы проверим, поддерживает ли OpenWrt ваш роутер, и по возможности соберём для него прошивку с Ianus.

**Хотите собрать сами?** Найдите свою модель и аппаратную версию в [каталоге OpenWrt](https://firmware-selector.openwrt.org/). Затем клонируйте репозиторий и выполните `scripts/build --list`. Если вашей модели в списке Ianus нет, сборку нужно адаптировать под неё.

| Роутер | Сборка | Установка |
| --- | --- | --- |
| TP-Link Archer AX55 EU v1 | [Инструкция](#сборка-и-проверка) | [Условия установки](docs/ax55-operator.md#установка-и-возврат) |
| TP-Link Archer C6U EU v1 | [Инструкция](openwrt/targets/vnext/tp-link/archer-c6u-v1/README.md) | Проверка на устройстве EU v1 ещё не завершена |

## Как подключить AmneziaWG через LuCI

При первом запуске задайте пароль администратора до подключения кабеля WAN. Затем подключите WAN и проверьте, что интернет работает.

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

## Сколько памяти остаётся на роутере

**TP-Link Archer C6U RU v1.0 с 128 МБ ОЗУ.** Проверили Ianus 1.0.0 с двумя профилями AmneziaWG. За 15 минут с одного компьютера скачали через VPN 150 МБ в три потока. В среднем оставалось доступно **27 % памяти, которую видит OpenWrt**. В отдельном тесте Ianus автоматически переключился на резервный VPN-сервер.

**TP-Link Archer AX55 v1.** Во время загрузки через AmneziaWG оставалось доступно в среднем **около 220 МиБ из 430 МиБ**, которые видит OpenWrt. С одним профилем и одним проводным клиентом провели по три загрузки длительностью около 20 секунд на скоростях 4 и 24 Мбит/с.

На обоих роутерах измеряли доступную память всей системы (`MemAvailable`). Для других роутеров [проверьте совместимость модели и аппаратной версии](#подойдёт-ли-мой-роутер).

## English

Ianus is an **AmneziaWG VPN client for your OpenWrt home router** with IPv4 split tunneling and automatic VPN failover. This release contains firmware source code only. After installing the firmware, import your AmneziaWG `.conf` file in LuCI and turn on the VPN. By default, destinations in the bundled list of Russian IPv4 ranges bypass the VPN. Other internet IPv4 traffic uses the tunnel while connected.

We built Ianus primarily to help Russian citizens use online services when the providers themselves restrict access. We do not endorse using Ianus to bypass blocks imposed by Roskomnadzor (RKN).

When Ianus detects a tunnel failure while the internet connection is up, it retries the active profile before trying backups in order. It stays on a working backup when the primary server returns. If all profiles fail, IPv4 traffic may go directly through the ISP while Ianus retries. OpenWrt handles IPv6 separately, so IPv6 may bypass the VPN. **No kill switch.**

**Lightweight.** Ianus runs on a TP-Link Archer C6U RU v1.0 with **128 MB of RAM**. During three simultaneous HTTPS downloads through AmneziaWG, [27% of system memory](#сколько-памяти-остаётся-на-роутере) remained available on average. Automatic VPN failover also worked in a separate test.

**Will Ianus work on my router?** We consider new models on request. [Contact us](#контакты) with the manufacturer, model, hardware revision and region if listed. We can check OpenWrt support and build firmware with Ianus for your router where feasible.

**Building it yourself?** Look up the exact model and revision in the [OpenWrt Firmware Selector](https://firmware-selector.openwrt.org/), then run `scripts/build --list` in your clone. If your model is missing from the Ianus list, you will need to adapt the build for it.

Ianus 1.0.0 includes [build instructions](#сборка-и-проверка) for **TP-Link Archer AX55 EU v1** and **TP-Link Archer C6U EU v1** on Linux ARM64. The repository contains no prebuilt images. Check the [AX55 installation prerequisites](docs/ax55-operator.md#установка-и-возврат) before building. The [C6U build](openwrt/targets/vnext/tp-link/archer-c6u-v1/README.md) still needs testing on EU v1 hardware.

## Сборка и проверка

[Как проверить другую модель](#подойдёт-ли-мой-роутер)

**AX55 EU v1.** Для установки требуется проверенный OpenWrt PR #25153 initramfs и доверенная запись для подписанного образа. Если доступна только штатная панель TP-Link, сначала изучите [условия установки и возврата](docs/ax55-operator.md#установка-и-возврат). После установки со сбросом LuCI доступен по `http://192.168.77.1/` через LAN.

**C6U EU v1.** Сборщик готовит образ для проверки. Установка на EU v1 пока не проверена. [Испытания с 128 МБ ОЗУ](#сколько-памяти-остаётся-на-роутере) проходили на C6U RU v1.0. У Archer C6 без буквы U другой профиль.

### 1. Клонируйте репозиторий и выберите модель

Если Git ещё не установлен, на Ubuntu выполните `sudo apt-get install git`.

```sh
git clone https://github.com/amphiforge/ianus-openwrt.git &&
cd ianus-openwrt &&
git switch --detach v1.0.0 &&
scripts/build --list
```

Сверьте модель, регион и аппаратную ревизию с наклейкой роутера.

| Модель | Цель сборки | Образ |
| --- | --- | --- |
| TP-Link Archer AX55 EU v1 | `ax55-eu-v1` | `sysupgrade.bin` |
| TP-Link Archer C6U EU v1 | `c6u-eu-v1` | `sysupgrade.bin` |

### 2. Подготовьте окружение при необходимости

Для обеих моделей нужны Linux ARM64 (`aarch64`), интернет и обычная учётная запись. Используйте файловую систему с учётом регистра и пути без пробелов. Сборщик скачивает исходники OpenWrt и собирает компилятор, ядро и пакеты.

`scripts/build ax55-eu-v1 --preflight` или `scripts/build c6u-eu-v1 --preflight` проверяет платформу, наличие основных инструментов и путь результата. Если зависимости уже установлены, переходите к сборке. На Ubuntu 24.04 ARM64 их можно установить следующими командами.

```sh
sudo apt-get update &&
sudo apt-get install -y build-essential clang flex bison gawk gettext git \
  libncurses-dev libssl-dev python3 python3-setuptools rsync unzip zlib1g-dev \
  file wget quilt patch cmake ninja-build device-tree-compiler squashfs-tools \
  libelf-dev zstd ca-certificates ccache curl libgmp-dev libmpc-dev libmpfr-dev \
  xz-utils subversion time perl pkg-config
```

### 3. Соберите образ

Выберите команду для своей модели и запустите её под обычным пользователем.

- **Archer AX55 EU v1** — `scripts/build ax55-eu-v1`
- **Archer C6U EU v1** — `scripts/build c6u-eu-v1`

Команда запускает хостовые тесты, собирает прошивку и проверяет образ офлайн.
При успехе она выводит имя файла, его SHA‑256 и путь к каталогу результата.
По умолчанию образ `*-sysupgrade.bin`, манифест пакетов и `SHA256SUMS`
находятся в `.work/builds/<цель>/<хеш-коммита>/output/`.
В архиве без Git вместо хеша используется `source`. Сборщик читает исходники из рабочего дерева.

<details>
<summary>Параллельная сборка, кеш и дополнительные проверки</summary>

По умолчанию используется одно задание. Увеличьте параллелизм через `--jobs N`. Для новой сборки той же ревизии укажите новый каталог через `--work-dir DIR`. Команда создаст в нём `buildroot/` и `output/`. Для повторной офлайн-проверки используйте `python3 scripts/verify-ax55.py DIR/output` или `python3 scripts/verify-c6u.py DIR/output` в зависимости от модели.

Для подготовки без компиляции используйте `scripts/build-ax55 --prepare-only BUILD_DIR OUTPUT_DIR` или `scripts/build-c6u --prepare-only BUILD_DIR OUTPUT_DIR`. `IANUS_OPENWRT_MIRROR_DIR` может указывать на каталог с Git-зеркалами `openwrt`, `packages`, `luci`, `routing`, `telephony` и `video`. `IANUS_DL_CACHE` может указывать на каталог кеша исходных архивов. Для сборки без сети требуются все закреплённые версии и архивы.

Хостовые тесты используют `cc`, CMake и закреплённый Jansson с патчем. Для офлайн-проверки образа нужны Python 3.11+, `fdtget` из `device-tree-compiler` и `unsquashfs` из `squashfs-tools`. Для сверки с доверенной контрольной суммой файла передайте `--image-sha256 SHA256`. Верификатор AX55 также поддерживает отсоединённую подпись Ed25519. Для этой проверки нужны OpenSSL 3 и параметры `--signature`, `--public-key` и `--public-key-sha256`. Контрольную сумму файла или отпечаток открытого ключа получите по доверенному каналу.

Сборщик использует закреплённые исходники OpenWrt и его feeds. Офлайн-проверка сверяет конкретный образ и файловый состав. Испытания установки, интерфейса и реального трафика относятся к конкретному образу и аппаратной ревизии. Их результаты фиксируются отдельно. [Профиль AX55](openwrt/targets/vnext/tp-link/archer-ax55-v1/README.md)

</details>

## Установка и справка

- [Установка и ручная проверка AX55](docs/ax55-operator.md) — вход в LuCI, профили, смена маршрута и восстановление доступа.
- [Устройство Ianus](docs/architecture.md) — границы компонентов, поведение сети и ответственность за проверку.
- [Происхождение исходников и образа](docs/provenance.md) — публичный тег, закреплённые входы и границы проверки.
- [Лицензии](docs/licensing.md) — лицензия Ianus и условия распространения сторонних компонентов.
- [Инструкции для агентов](AGENTS.md) — действия в репозитории и границы работы с устройством.

## Контакты

По вопросам об Ianus пишите на <level_van8a@icloud.com>.

Для проверки совместимости достаточно переписать данные модели с наклейки, например `TP-Link Archer AX55 (EU), Ver. 1.0`. Не присылайте фото наклейки, серийный номер, MAC-адрес, файлы `.conf`, ключи и пароли.
