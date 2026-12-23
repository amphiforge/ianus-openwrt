# Лицензии Ianus для OpenWrt

Собственный код Ianus, включая интерфейс LuCI, распространяется по MIT.
Текст находится в корневом файле `LICENSE`. Сторонние материалы сохраняют
условия и уведомления своих правообладателей.

## Архивы исходников

В таблицах ниже пути указаны относительно корня каждого распакованного архива.
Ссылки на тексты в `licenses/` открываются без доступа к сети. Исходные
заголовки и уведомления сохранены в архивах.

### AmneziaWG Tools 1.0.20260618.2

Архив `vendor/amneziawg-tools/amneziawg-tools-1.0.20260618.2.tar.zst`.
Основной текст GPLv2 находится в `vendor/amneziawg-tools/COPYING` и внутри
архива. У отдельных файлов есть собственные условия.

| Файлы | Условия и уведомления |
| --- | --- |
| `src/netlink.h`, `contrib/embeddable-wg-library/wireguard.c` | `LGPL-2.1+` ([LGPL-2.1](licenses/LGPL-2.1.txt) или более поздняя версия). Jason A. Donenfeld, 2015–2020, и Pablo Neira Ayuso, 2008–2012. |
| `contrib/embeddable-wg-library/wireguard.h`, `contrib/embeddable-wg-library/test.c` | `LGPL-2.1+` ([LGPL-2.1](licenses/LGPL-2.1.txt) или более поздняя версия). Jason A. Donenfeld, 2015–2020. |
| `src/uapi/linux/linux/wireguard.h` | `(GPL-2.0 WITH Linux-syscall-note) OR MIT`. [Текст исключения Linux-syscall-note](licenses/Linux-syscall-note.txt). |
| `src/uapi/openbsd/net/if_wg.h` | ISC. Текст в `debian/copyright`. |
| Файлы с пометкой `MIT` или `GPL-2.0 OR MIT` | Текст MIT в `debian/copyright`. Для каждого файла действует его собственная пометка. |
| `contrib/external-tests/haskell/package.yaml` | В описании тестового пакета указано `PublicDomain`. |

Обозначение `LGPL-2.1+` соответствует `LGPL-2.1-or-later`. Файл
`debian/copyright` относит к этой группе `src/netlink.h` и весь каталог
`contrib/embeddable-wg-library/*`.

### Jansson 2.14.1

Архив `vendor/jansson/source.tar.gz.b64` содержит исходники в формате
tar.gz, закодированные в Base64. Файл `vendor/jansson/LICENSE` совпадает
с `LICENSE` внутри архива. Он содержит MIT и уведомление Lucent Technologies.

| Файл | Условия и уведомления |
| --- | --- |
| `src/dtoa.c` | David M. Gay, Lucent Technologies. Полный текст условий для `dtoa` приведён в `LICENSE` и в заголовке файла. |
| `src/strconv.c` | Для адаптации кода CPython действует [лицензионное соглашение Python Software Foundation, версия 2](licenses/CPython-LICENSE.txt). Происхождение и изменения описаны ниже. |
| `CleanSpec.mk` | Copyright (C) 2007 The Android Open Source Project. [Apache License 2.0](licenses/Apache-2.0.txt). |
| `cmake/FindSphinx.cmake` | [Уведомление SBIA и условия соглашения, части B и C](licenses/SBIA-FindSphinx.txt). |
| `cmake/CodeCoverage.cmake` | [Boost Software License 1.0](licenses/BSL-1.0.txt). |
| `src/lookup3.h` | Bob Jenkins, май 2006 года. Автор отнёс код `lookup3` к общественному достоянию и указал на отсутствие гарантий. |

Дополнительные уведомления MIT сохранены в заголовках файлов. Среди авторов
указаны Basile Starynkevitch (`src/memory.c`), Graeme Smecher
(`src/pack_unpack.c`, `test/suites/api/test_pack.c`, `test/suites/api/test_unpack.c`),
Sean Bright (`src/version.c`, `test/suites/api/test_version.c`) и Robert Poor
(`examples/simple_parse.c`).

#### Фрагмент CPython в Jansson

Copyright (c) 2001-2024 Python Software Foundation; All Rights Reserved

В ветке `DTOA_ENABLED` функция Jansson `jsonp_dtostr()` использует код
[format_float_short() из CPython](https://github.com/python/cpython/blob/2cf18a44303b6d84faa8ecffaecc427b53ae121e/Python/pystrtod.c#L969).
В Jansson форматирование чисел адаптировано для JSON. Функция вызывает
`dtoa_r()`, учитывает заданную точность и записывает результат в буфер
вызывающей стороны с проверкой его размера. Адаптация входит в Jansson.
Патч `vendor/jansson/ianus.patch` меняет только `src/load.c`.

В поставку включён [полный файл LICENSE](licenses/CPython-LICENSE.txt)
из [исходной ревизии CPython](https://github.com/python/cpython/blob/2cf18a44303b6d84faa8ecffaecc427b53ae121e/LICENSE).

## Компоненты сборки

Перечень выше относится к исходникам. При распространении готовых пакетов
или образов отдельно проверяйте их состав и комплект уведомлений.

| Компонент | Условия |
| --- | --- |
| Jansson в составе Ianus | Рецепт статически связывает контроллер с Jansson и устанавливает файл `LICENSE` библиотеки. Условия отдельных файлов приведены выше. |
| Данные IPverse `ru-ipv4.txt` | CC0-1.0. Снимок и исходная ревизия закреплены в `vnext/datasets/ru-ipv4.manifest.json`. |
| Файлы сборки AmneziaWG | Файлы `openwrt/feeds/ianus/amneziawg/Makefile` и `openwrt/feeds/ianus/amneziawg-tools/Makefile` распространяются на условиях `GPL-2.0-only`. Лицензия MIT собственного кода Ianus на эти файлы не распространяется. |
| AmneziaWG, OpenWrt, BusyBox и патчи сторонних компонентов | Лицензии исходных проектов и файлов. `dnsmasq` допускает GPLv2 или GPLv3. |
| LuCI | Фреймворк LuCI поставляется под Apache-2.0. |

## Патчи BusyBox для Archer C6U EU v1

В сборке Ianus 1.0.0 для OpenWrt 25.12.5 используются два патча из
`openwrt/targets/vnext/tp-link/archer-c6u-v1/build/`.

- `busybox-package.patch` изменяет [рецепт OpenWrt](https://github.com/openwrt/openwrt/blob/f5dae5ece4805730c5e2850f8aa84765af2f6b32/package/utils/busybox/Makefile)
  (`GPL-2.0-or-later`). Он повышает версию пакета BusyBox с `1.37.0-r6` до
  `1.37.0-r7` и добавляет подготовку исходников `ntpd` и скрипта запуска `sysntpd`.
- `busybox-1.37.0-ntp-history.patch` изменяет `networking/ntpd.c` из
  [BusyBox 1.37.0](https://busybox.net/downloads/busybox-1.37.0.tar.bz2)
  ([GPLv2](https://busybox.net/license.html)) после применения штатных патчей OpenWrt.
  С этим патчем `ntpd` передаёт Ianus сведения о коррекциях системного времени.
  При подключении WAN служба повторно запрашивает через DNS адреса серверов NTP,
  которые ранее не удалось определить.

## `libmbedcrypto` в сборках Ianus

Ниже приведены результаты проверки двух рецептов TP-Link для 1.0.0.
Перед распространением образов 1.0.1 для каждой модели, включая M3000
и NC-1812, отдельно сверьте версии библиотек, применённые патчи и комплект
уведомлений по манифесту сборки и [ревизиям исходников](provenance.md).

Ianus 1.0.0 использует библиотеку `libmbedcrypto` из пакета OpenWrt
`libmbedtls21`. Исходники Mbed TLS, патчи OpenWrt к ним и скомпилированная
библиотека в этот репозиторий не входят.

| Модель | Пакет `libmbedtls21` | Лицензия исходного Mbed TLS | Патчи OpenWrt | Условия OpenWrt |
| --- | --- | --- | --- | --- |
| Archer AX55 EU v1 | [3.6.8-r2](https://github.com/openwrt/openwrt/blob/6bd48701eff9ac65bb626b6c903f5f2155bbfa6e/package/libs/mbedtls/Makefile) | [3.6.8](https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6.8/LICENSE) | [2 патча](https://github.com/openwrt/openwrt/tree/6bd48701eff9ac65bb626b6c903f5f2155bbfa6e/package/libs/mbedtls/patches) | [COPYING](https://github.com/openwrt/openwrt/blob/6bd48701eff9ac65bb626b6c903f5f2155bbfa6e/COPYING) |
| Archer C6U EU v1 | [3.6.6-r2](https://github.com/openwrt/openwrt/blob/f5dae5ece4805730c5e2850f8aa84765af2f6b32/package/libs/mbedtls/Makefile) | [3.6.6](https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6.6/LICENSE) | [4 патча](https://github.com/openwrt/openwrt/tree/f5dae5ece4805730c5e2850f8aa84765af2f6b32/package/libs/mbedtls/patches) | [COPYING](https://github.com/openwrt/openwrt/blob/f5dae5ece4805730c5e2850f8aa84765af2f6b32/COPYING) |

Обе исходные версии Mbed TLS допускают выбор `Apache-2.0 OR GPL-2.0-or-later`.
В обоих рецептах OpenWrt указано `PKG_LICENSE:=GPL-2.0-or-later`.
Для изменений OpenWrt учитывайте также `COPYING` соответствующей ревизии.
В перечисленных патчах нет отдельного разрешения на использование правок
по Apache-2.0.

### Что меняют патчи

- **Обе модели.** `101-remove-test.patch` исключает каталоги `fuzz` и `test`
  из сборки программ в `programs/CMakeLists.txt`.
- **AX55.** `102-fix-arm32-build-error-against-GCC-15.3.patch` меняет условие
  в `library/common.h` для ARM32 и x86 с GCC от 15.3. На архитектуре AX55
  (`aarch64_cortex-a53`) эта ветка не включается.
- **C6U.** Патчи `001` и `002` уточняют обработку подписей RSA-PSS в TLS 1.2
  и добавляют тесты совместимости. `100-fix-gcc14-build.patch` меняет условие
  в `library/common.h` для GCC от 14.1.

### Распространение готовых сборок

При распространении штатной сборки учитывайте условия GPL для пакета и
патчей. Один из способов выполнить требования [GPLv2, §3](https://spdx.org/licenses/GPL-2.0-only.html) —
приложить полные соответствующие исходники со всеми применёнными правками.
Для поставки `libmbedcrypto` по Apache-2.0 отдельно проверьте, что условия
исходников и каждого применённого патча позволяют такую поставку.
