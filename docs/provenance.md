# Происхождение и границы проверки

Четыре рецепта используют пакет Ianus `1.0.1-r1` из исходников этого репозитория. Все рассчитаны на обновление совместимой версии OpenWrt через `sysupgrade`. [Сборка из тега](../README.md#сборка-и-проверка)

## TP-Link Archer C6U EU v1

Цель `c6u-eu-v1` использует [OpenWrt 25.12.5](https://github.com/openwrt/openwrt/tree/f5dae5ece4805730c5e2850f8aa84765af2f6b32), `r33051-f5dae5ece4`, Linux `6.12.94`, `ramips/mt7621`, `tplink_archer-c6u-v1` и `mipsel_24kc`. [Версии и контрольные суммы](../openwrt/targets/vnext/tp-link/archer-c6u-v1/build/openwrt.lock) · [Ревизии feeds](../openwrt/targets/vnext/tp-link/archer-c6u-v1/build/feeds.lock)

Профиль C6U использует свою конфигурацию и патч синхронизации времени для BusyBox 1.37.0. Патч dnsmasq и параметр первого входа берутся из профиля AX55 с проверкой SHA-256. Ядро и модули собираются вместе. Проверка образа охватывает разметку C6U, метаданные, файловую систему и соответствие модулей ядру. [Границы поддержки C6U](../openwrt/targets/vnext/tp-link/archer-c6u-v1/README.md)

## TP-Link Archer AX55 EU v1

| Вход | Закреплённая версия |
| --- | --- |
| OpenWrt | `r38511-6bd48701ef`, Linux `6.18.64`. [Ревизия OpenWrt](https://github.com/openwrt/openwrt/tree/6bd48701eff9ac65bb626b6c903f5f2155bbfa6e) |
| Профиль устройства | `qualcommax/ipq50xx`, `tplink_archer-ax55-v1`, пакеты `aarch64_cortex-a53`. [Профиль AX55](../openwrt/targets/vnext/tp-link/archer-ax55-v1/README.md) |
| Поддержка AX55 | Патч из [OpenWrt PR #25153](https://github.com/openwrt/openwrt/pull/25153), закреплённый в рецепте AX55. |
| Feeds OpenWrt | Ревизии в [feeds.lock](../openwrt/targets/vnext/tp-link/archer-ax55-v1/build/feeds.lock). |
| AmneziaWG Tools | Архив исходников `1.0.20260618.2` в [vendor/amneziawg-tools](../vendor/amneziawg-tools/), контрольная сумма в [openwrt.lock](../openwrt/targets/vnext/tp-link/archer-ax55-v1/build/openwrt.lock). |

## Cudy M3000 EU2.0

Цель `m3000-v1` использует OpenWrt 25.12.5, `mediatek/filogic`, профиль `cudy_m3000-v1`. Она рассчитана на Realtek RTL8221B и штатный U-Boot. Маркер R37 встречается на разных аппаратных вариантах. Для YT8821 и разметки `ubootmod` нужен другой образ. [Версии и контрольные суммы](../openwrt/targets/vnext/cudy/m3000-v1/build/openwrt.lock) · [Ревизии feeds](../openwrt/targets/vnext/cudy/m3000-v1/build/feeds.lock)

## Netcraze Ultra NC-1812

Цель `nc-1812` использует OpenWrt 25.12.6, `mediatek/filogic`, профиль `netcraze_nc-1812` для платы с NAND Fudan FM25G02B. В состав входят драйвер USB CDC Ethernet и `usb-modeswitch`. Работу конкретного LTE-модема и настройки оператора проверяйте отдельно. [Версии и контрольные суммы](../openwrt/targets/vnext/netcraze/nc-1812/build/openwrt.lock) · [Ревизии feeds](../openwrt/targets/vnext/netcraze/nc-1812/build/feeds.lock)

## Проверка результатов

Команда `scripts/build` для выбранной модели запускает хостовые тесты, собирает образ и проверяет результат офлайн. Для повторной проверки сохраните каталог `output/` целиком. В нём находятся манифест пакетов, входные версии и контрольные суммы. Для отчёта сохраните публичную ревизию исходников, сведения об окружении сборки, SHA‑256 файла sysupgrade и результат верификатора.

В репозитории доступны исходники и рецепты сборки. Офлайн-проверка относится к конкретному полученному образу и его файловому составу. Установка, работа LuCI и маршрутизация клиентского трафика требуют отдельных проверок для точного SHA‑256 образа и аппаратной ревизии. Результаты прежних испытаний не подтверждают работу новых образов 1.0.1. [Операторская инструкция для AX55](ax55-operator.md)

Собственный код Ianus распространяется по MIT. Сторонние компоненты сохраняют условия своих правообладателей. [Лицензия MIT](../LICENSE) · [Лицензии зависимостей](licensing.md)
