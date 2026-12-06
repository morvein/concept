![CONCEPT — Concept of Truth](assets/concept-banner.png)

# CONCEPT

**CONCEPT** — консольный OSINT-инструмент проекта **Concept of Truth** для исследования публичной информации о доменах, веб-сайтах и их инфраструктуре.

Компактная консольная OSINT-утилита на Python 3.11+ для анализа публичной информации о доменах. Минималистичное англоязычное меню с крупной голубой ASCII-надписью `CONCEPT` и строкой `Author : morvein`. Без черепа и строк Tool/Version.

## Возможности

- **IP Lookup:** A/AAAA, PTR, IP RDAP через IANA Bootstrap, ASN и владелец сети из RIPEstat, приблизительные страна/регион/город из ipapi.co. Известные CDN отмечаются отдельно; IP пограничного узла не называется исходным сервером. Неизвестный хостинг или прокси не угадывается.
- **Domain Lookup:** RDAP для корневого регистрируемого домена; регистратор, даты, возраст, статусы, nameservers, DNSSEC и публичная организация-регистрант. WHOIS на TCP/43 используется при недоступном RDAP; сервер определяется через IANA.
- **Contact Search:** главная страница, переданный путь и найденные внутренние страницы контактов, компании и юридической информации. Email, телефоны, организации, адреса, реквизиты, социальные сети и мессенджеры; у каждого значения указаны страницы-источники. Поддерживаются HTML, mailto/tel, JSON-LD и microdata. Дубликаты объединяются.
- **Subdomain Search:** crt.sh, архивные публичные результаты urlscan.io и ссылки сайта. Обработка wildcard, фильтрация по границе домена, проверка A/AAAA. Имена с ответами DNS, исторические неразрешающиеся имена и ошибки DNS выводятся отдельно. Перебора имён и сканирования портов нет.
- **Technology Detection:** 23 технологии в девяти категориях. Заголовки, HTML, метатеги, адреса JS, имена cookie и CNAME. Каждая технология сопровождается признаком; версия выводится только при явном указании. Правила находятся в `data/signatures.json`.
- **Full Scan:** все пять модулей асинхронно с общим кэшем DNS, HTTP, robots.txt и отрисованного HTML. Отказ отдельного источника или модуля не прерывает остальные.

Ввод `shop.example.co.uk` сохраняется как хост для IP/HTTP, а регистрационные запросы идут к `example.co.uk`. Корень определяется по встроенному снимку Public Suffix List из установленного `tldextract`, без отдельных фоновых запросов. IDN преобразуются в ASCII. Обновить снимок можно обновлением `tldextract` в пределах `requirements.txt`.

## Установка: Windows PowerShell

Установите Python 3.11 или новее, затем откройте папку проекта:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe main.py
```

Активация виртуального окружения и изменение Execution Policy не требуются.

В текущей рабочей папке `.venv` уже подготовлена. Для проверок Chromium установлен локально в `.runtime/browsers`. Чтобы использовать эту установку:

```powershell
$env:PLAYWRIGHT_BROWSERS_PATH = "$PWD\.runtime\browsers"
.\.venv\Scripts\python.exe main.py
```

## Установка: Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m playwright install --with-deps chromium
.venv/bin/python main.py
```

Системные библиотеки Chromium могут потребовать прав администратора при установке `--with-deps`. Без Chromium обычный HTML продолжает обрабатываться; если понадобится JavaScript, появится явный статус `Unavailable` для отрисовки.

## Запуск

Без аргументов открывается меню:

```text
    CONCEPT
    Author : morvein

    [01] IP Lookup
    [02] Domain Lookup
    [03] Contact Search
    [04] Subdomain Search
    [05] Technology Detection

    [06] Full Scan
    [00] Exit

```

Прямой запуск (на Linux замените путь к интерпретатору на `.venv/bin/python`):

```powershell
.\.venv\Scripts\python.exe main.py example.com
.\.venv\Scripts\python.exe main.py https://www.example.com/contact --module contacts
.\.venv\Scripts\python.exe main.py example.com --module domain
.\.venv\Scripts\python.exe main.py example.com --module technologies --no-browser
.\.venv\Scripts\python.exe main.py example.com --max-pages 3 --timeout 15
```

`--module`: `ip`, `domain`, `contacts`, `subdomains`, `technologies`, `full` (по умолчанию). `--timeout`: 1–60 секунд на сетевую операцию; это не общий дедлайн Full Scan. `--max-pages`: 1–10, по умолчанию 10. `--no-browser` отключает JavaScript fallback.

Enter после поиска возвращает меню. Ctrl+C во время поиска отменяет текущий анализ и возвращает меню; в главном меню завершает программу. В прямом запуске отмена возвращает код 130. Код 1 означает недоступность всех запрошенных модулей; отсутствие найденных данных считается нормальным результатом. Некорректные аргументы возвращают код 2.

Покупка API-ключей не требуется. Если urlscan ограничивает анонимный поиск, можно передать необязательный ключ своего аккаунта:

```powershell
$env:URLSCAN_API_KEY = "your-key"
```

```bash
export URLSCAN_API_KEY="your-key"
```

Ключ не печатается и не пересылается на другой хост при перенаправлении.

## Ограничения и статусы

- Контактный обход ограничен десятью попытками загрузки страниц на введённом хосте и его www-алиасе. Страницы других хостов не обходятся. robots.txt проверяется для каждой страницы и динамического ресурса; поддерживаются группы User-agent, Allow/Disallow, wildcard, длиннейшее правило, Crawl-delay и Request-rate. При недоступном robots.txt обход останавливается, кроме ответов 404/410. Задержка сайта свыше 30 секунд приводит к пропуску с пояснением.
- Между запросами к одному origin выдерживается не менее секунды, одновременно выполняется не более восьми HTTP-запросов и шестнадцати DNS-запросов. После HTTP 429 или исчерпания лимита origin больше не запрашивается до следующего анализа. Автоматических повторов, обхода CAPTCHA и входа в аккаунты нет.
- Playwright запускается лениво для HTML с малым количеством текста и скриптами. Все сетевые запросы страницы перехватываются и обслуживаются тем же защищённым HTTPX-клиентом: только GET на целевой сайт, максимум 40 ресурсов на страницу. Изображения, шрифты, медиа, WebSocket, Service Worker и сторонние ресурсы блокируются. Поэтому некоторые приложения с внешними API или сложным рендерингом могут дать неполные результаты.
- Частные, локальные, link-local, CGNAT, multicast, документационные и иные непубличные IP блокируются, включая IPv6 и переходные адреса. Если DNS содержит публичные и непубличные адреса одновременно или одна семья адресов не проверена, соединение запрещено. HTTP соединяется именно с проверенным IP, сохраняя TLS SNI, проверку сертификата и Host. Перенаправления проверяются заново; прокси из окружения отключены. WHOIS также подключается только к проверенному публичному IP.
- Максимум 8 MiB распакованного HTTP-ответа, 512 KiB для robots.txt и WHOIS, пять HTTP-перенаправлений, 1 000 кандидатов поддоменов и пять страниц urlscan по 100 записей. При достижении ограничения выводится пояснение о неполноте. Эти источники не гарантируют полный список поддоменов.
- `Not Found` — успешная проверка без данных; `Unavailable` — ошибка/блокировка/неподдерживаемый ответ; `Redacted` — явное скрытие регистрационных сведений; `Timeout` — превышен тайм-аут; `Rate Limited` — ограничение источника; `API Key Required` — источник требует ключ. `OK` и `Partial` описывают итог модуля. Детальные статусы каждого отказавшего источника выводятся отдельно.
- Внешние заголовки и сигнатуры могут быть изменены владельцем сайта. Отсутствие признака не доказывает отсутствие технологии, CDN или прокси. Геолокация приблизительная; владелец IP-сети не обязательно является хостером сайта. Извлекаются только публичные организационные контакты; скрытые элементы и JSON-LD типа Person не используются как источники контактов.

## Источники и документация

Форматы и ограничения изучены 6 декабря 2026 года. Рабочие запросы выполняются напрямую к указанным сервисам:

| Источник | Формат и использование | Ограничения |
| --- | --- | --- |
| [IANA Bootstrap](https://www.iana.org/assignments/rdap-dns/rdap-dns.xhtml), [JSON-реестры](https://data.iana.org/rdap/), [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224.html) | `services: [[keys, urls]]`; `dns.json`, `ipv4.json`, `ipv6.json`; для IP выбирается самое специфичное совпадение | Кэш на время анализа |
| [RDAP, RFC 9083](https://www.rfc-editor.org/rfc/rfc9083.html) | `domain/{domain}`, `ip/{address}`; events, entities/vCard, nameservers, secureDNS | Лимиты задаёт конкретный реестр; 429 отображается отдельно |
| [WHOIS, RFC 3912](https://www.rfc-editor.org/rfc/rfc3912.html) | TCP/43, CRLF, сервер зоны из `whois.iana.org` | Свободный текст; распознавание полей зависит от формата реестра; порт может быть закрыт провайдером |
| [DNS / dnspython](https://dnspython.readthedocs.io/en/stable/async-resolver-class.html) | Системный DNS-резолвер, A/AAAA/PTR/CNAME | NXDOMAIN и NoAnswer отделены от тайм-аутов и ошибок |
| [RIPEstat](https://stat.ripe.net/docs/data-api/ripestat-data-api), [prefix-overview](https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview.html) | `https://stat.ripe.net/data/prefix-overview/data.json?resource=IP`; `data.asns[].asn/holder` | Сервис допускает 8 одновременных запросов; для регулярных >1 000 запросов в день просит регистрацию |
| [ipapi.co](https://ipapi.co/api/) | `https://ipapi.co/{IP}/json/`; country_name, region, city, asn, org | Бесплатный доступ ограничен политикой сервиса; HTTP 429 и JSON error обрабатываются |
| [crt.sh](https://crt.sh/), [репозиторий оператора](https://github.com/crtsh/certwatch_db), [обсуждение JSON](https://github.com/crtsh/certwatch_db/issues/38) | `https://crt.sh/?q=%25.example.com&output=json`; массив с многострочным `name_value` | Публичный JSON-интерфейс без формального SLA или опубликованной стабильной квоты. Один запрос на анализ; 502 не считается пустым результатом |
| [urlscan Search](https://docs.urlscan.io/apis/urlscan-openapi/search/searchdatasource), [поля](https://docs.urlscan.io/pages/search-api-reference), [лимиты](https://docs.urlscan.io/pages/api-rate-limits) | GET `/api/v1/search/`, `q=page.domain:example.com`, results, page.domain, task.url, sort/search_after | Квоты зависят от доступа; учитываются X-Rate-Limit и 429. История анонимного поиска может быть ограничена. Новые сканы не отправляются |
| [Публичные страницы](https://www.rfc-editor.org/rfc/rfc9309.html) | HTTPX + BeautifulSoup4; Playwright только при необходимости | robots.txt, ограниченный обход, без стороннего сбора и обхода защит |

IPinfo, ICANN Lookup, Wappalyzer, crt.sh и Sherlock использованы как референсы структуры вывода и минималистичного интерфейса. Это самостоятельная утилита; платные API этих продуктов не требуются.

## Структура

```text
main.py                  # меню, прямой запуск, Full Scan, вывод
utils.py                 # Target, PSL, безопасный HTTP/DNS, robots, кэш, Playwright
modules/ip.py
modules/domain.py
modules/contacts.py
modules/subdomains.py
modules/technologies.py
data/signatures.json     # расширяемые признаки технологий
requirements.txt
LICENSE                  # лицензия MIT
assets/concept-banner.png # баннер проекта
tests/test_core.py       # независимые проверки с фикстурами
tests/test_dynamic.py    # проверка настоящего Chromium на фикстурах
tests/live_smoke.py       # явная проверка публичных источников
tests/live_suite.py       # расширенные живые проверки без моков
```

Модули экспортируют `async lookup(ctx)` и возвращают словарь с `title`, `target`, `status`, `fields`, `sections`, `sources`, `issues`. Их можно запускать независимо внутри `async with Context(normalize(value)) as ctx`. Контекст хранится только в памяти до завершения анализа.

Новая сигнатура добавляется в JSON как объект с `name`, `category`, `rules`. Правило содержит `source` (`html`, `script`, `header`, `meta`, `cookie`, `dns`), регулярное выражение `pattern`, для заголовков/метатегов — `key`, при явной версии — номер группы `version_group`. Одного совпадения достаточно; найденный фрагмент выводится как доказательство. Для cookie выводится только имя, без значения сессии.

## Проверки

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py" -v
$env:CONCEPT_TEST_BROWSER = "1"
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_dynamic.py" -v
.\.venv\Scripts\python.exe tests/live_smoke.py
.\.venv\Scripts\python.exe tests/live_suite.py
```

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
CONCEPT_TEST_BROWSER=1 .venv/bin/python -m unittest discover -s tests -p 'test_dynamic.py' -v
.venv/bin/python tests/live_smoke.py
.venv/bin/python tests/live_suite.py
```

Обычные тесты не требуют сети. Динамический тест использует установленный Chromium и подставляет HTML/JSON в памяти; настоящих запросов к тестовым URL нет. `live_smoke.py` выполняет реальный Full Scan `example.com` с ограничением двух контактных страниц и поиск контактов на трёх страницах `www.python.org`; ошибки внешних сервисов выводятся явно. Проверено на Windows с Python 3.12; Linux-инструкции предоставлены, но на Linux в этой среде не запускались.

`live_suite.py` выполняет расширенный набор настоящих запросов: IP/DNS/RDAP/WHOIS, IDN, контакты организаций, технологии нескольких сайтов, Chromium на JS-странице, поддомены, Full Scan, общий кэш, статусы HTTP, тайм-ауты, robots.txt, блокировку частных адресов и перенаправлений, а также интерактивный запуск CLI. Ответы не подменяются. Между проверками запросы выполняются последовательно с обычными ограничениями утилиты; отчёт с фактическими данными сохраняется в `.runtime/live-results.json`. `PASS` означает выполненные проверки, `EXTERNAL` — проверку, заблокированную источником или сетью (не считается успехом), `FAIL` — невыполненное утверждение или неожиданную ошибку. Для воспроизведения динамических проверок требуется установленный Chromium; локальная установка `.runtime/browsers` подхватывается этим тестовым сценарием автоматически.

Последние результаты, исправления и ограничения: [tests/LIVE_TEST_RESULTS.md](tests/LIVE_TEST_RESULTS.md). Выборочный повтор без лишних запросов к остальным источникам: `python tests/live_suite.py --only "WHOIS" "Contacts:"`. Предыдущие попытки сохраняются в истории итогового JSON.

## Лицензия

Проект распространяется по лицензии [MIT](LICENSE).

Автор: **morvein** · Проект: **Concept of Truth**.
