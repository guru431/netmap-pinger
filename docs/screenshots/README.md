# Netmap Pinger screenshots · Скриншоты Netmap Pinger

[English overview](../../README.md) · [Русское описание](../../README.ru.md)

The **Atlas** demo connects an office and a data centre. The North Gate router has three monitored addresses. Its WAN address stops answering at 14:24 Moscow time while LAN and VPN stay reachable. The printer is offline.

Демонстрационная карта **«Атлас»** объединяет офис и дата-центр. У маршрутизатора North Gate три адреса. В 14:24 по Москве внешний адрес перестаёт отвечать, а LAN и VPN остаются доступны. Принтер не отвечает.

## Gallery · Галерея

| English | Русский | What to look for / Что показано |
| --- | --- | --- |
| [Diagram](diagram.png) | [Схема](diagram.ru.png) | Two sites and the selected router's neighbours / Две площадки и соседи выбранного маршрутизатора |
| [Map](map.png) | [Карта](map.ru.png) | Saved layout and one dot per address / Сохранённая расстановка узлов и точки состояния адресов |
| [Node editor](editor.png) | [Редактор узла](editor.ru.png) | Address order, comments and channel labels / Порядок адресов, комментарии и метки каналов |
| [Statistics](statistics.png) | [Статистика](statistics.ru.png) | Three hours of latency and packet loss / Задержка и потери за три часа |
| [Compare RTT](comparison.png) | [Сравнение RTT](comparison.ru.png) | WAN, LAN and VPN with a shared cursor / WAN, LAN и VPN с общим курсором |
| [History](history.png) | [История](history.ru.png) | Two earlier outages and one in progress / Два завершённых обрыва и один продолжающийся |
| [Appearance](appearance.png) | [Оформление](appearance.ru.png) | Theme, language and scale / Тема, язык и масштаб |
| [Mobile diagram](diagram-mobile.png) | [Схема на телефоне](diagram-mobile.ru.png) | A single site in focus / Устройства одной площадки |
| [Mobile node details](node-mobile.png) | [Карточка на телефоне](node-mobile.ru.png) | Reachability and actions for each address / Состояние и действия для каждого адреса |

The PNGs show the Graphite dark theme in a desktop browser at **1440 × 1000** and a touch viewport at **390 × 844**. Both languages use the same fictional devices and measurements.

Снимки сделаны в тёмной теме «Графит». Размер окна на компьютере — **1440 × 1000**, при эмуляции телефона — **390 × 844**. В обеих версиях одни и те же вымышленные устройства и результаты измерений.

## Reproduce the screenshots · Как повторить съёмку

From the repository root, build the Rust fixture server and activate your Python virtual environment. Playwright for Python controls the browser.

В корне репозитория соберите сервер тестовых данных на Rust и активируйте виртуальное окружение Python. Браузером управляет Playwright для Python.

```sh
cargo build --locked --features fixtures
python -m pip install playwright
python -m playwright install chromium
python -m tools.capture_screenshots
```

With Edge or Chrome already installed, skip the Chromium download and add `--channel msedge` or `--channel chrome` to the last command. Use `--output <directory>` to preview the images outside this folder.

Если Edge или Chrome уже установлен, пропустите загрузку Chromium и добавьте к последней команде `--channel msedge` или `--channel chrome`. Для пробной съёмки в другую папку укажите `--output <каталог>`.

The [capture script](../../tools/capture_screenshots.py) starts the [Rust fixture server](../../src/fixtures.rs) on loopback and blocks external requests. The server generates three hours of samples in memory with polling and mail disabled. Set `NETMAP_RUST_BIN` for a custom binary location. Rebuild the server after changing the interface.

[Скрипт съёмки](../../tools/capture_screenshots.py) запускает [сервер на Rust](../../src/fixtures.rs) на локальном порту и блокирует внешние запросы. Сервер создаёт три часа измерений в памяти. Опрос и отправка писем отключены. Для нестандартного пути к бинарнику задайте `NETMAP_RUST_BIN`. После изменений интерфейса пересоберите сервер.
