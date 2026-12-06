# Живые проверки CONCEPT

Дата завершения: 2026-12-06 19:38 (Asia/Bishkek, UTC+6). Windows, Python 3.12.

Проведено 30 проверок: 29 PASS, 1 EXTERNAL, 0 FAIL.

Это реальные DNS, HTTP, RDAP, WHOIS и Chromium-запросы. Ответы в живом сценарии не подменялись. Дополнительно прошли 23 изолированные проверки, включая регрессии обнаруженных ошибок и Chromium на тестовом HTML.

## Основные результаты

- www.python.org: получены 4 IPv4 и 4 IPv6, ASN AS54113, Fastly и приблизительная геолокация. CDN не выдаётся за исходный сервер. Для 1.1.1.1 отдельный настоящий PTR-запрос вернул one.one.one.one.
- python.org: регистрация через RDAP для корневого домена при вводе полного URL с www. IDN bücher.de успешно преобразован и запрошен. Для nic.ru выполнен настоящий WHOIS fallback через IANA и whois.tcinet.ru по TCP/43.
- python.org: найдены публичные профили организации. Hetzner: найдены организация, email, телефоны, адрес, VAT/HRB и социальные профили с URL-источниками; контактный обход ограничивался тремя страницами.
- WordPress, Joomla, Drupal, Next.js, Nuxt.js, Tilda, Shopify и jQuery подтверждены на реальных сайтах. В сумме обнаружены признаки во всех девяти поддерживаемых категориях. Это не проверка каждой существующей версии всех 23 сигнатур.
- quotes.toscrape.com/js/: в исходном HTML отсутствовали цитаты; настоящий Chromium исполнил JavaScript и сформировал содержимое.
- example.com: crt.sh и urlscan.io отработали. Найдено 6 уникальных поддоменов: 1 с текущими адресами DNS и 5 исторических/неразрешающихся.
- Full Scan example.org: все пять модулей вернули структурированные результаты; главная страница и robots.txt были загружены по одному разу за счёт общего кэша.
- httpbin.org: подтверждены обработка HTTP 401/404/429/503, остановка запросов после 429, тайм-аут, robots.txt и публичное перенаправление на example.org.
- Частные IPv4/IPv6 и metadata IP заблокированы до передачи в сетевой транспорт: ноль соединений. Несуществующий домен вернул Not Found без выдуманных адресов.
- Интерактивный CLI выполнил настоящий поиск WordPress и вернулся в меню. SIGINT во время реального задержанного HTTP-запроса завершил прямой запуск кодом 130 без traceback.

## Исправления по результатам проверки

- Пустое поле org в WHOIS больше не захватывает следующую строку taxpayer-id; nameservers очищаются от поясняющих IP и конечной точки.
- Добавлено распознавание VAT Reg. No. и немецких HRB/HRA.
- Ссылки на privacy/settings/help/opt-out больше не считаются профилями организации. Короткие допустимые имена профилей сохраняются.
- Международный телефон с необязательным национальным префиксом (0) нормализуется корректно: +49 (0)9831 505-0 → +4998315050.

## Ограничения живого прогона

- Перенаправление на частный IP не удалось проверить полностью через публичный сервер: httpbin.org сам вернул 403 «Forbidden redirect target» вместо 302. Сценарий помечен EXTERNAL и не засчитан в PASS. Реальное публичное перенаправление прошло; защита от частного перенаправления дополнительно прошла изолированный тест.
- ipapi.co вернул 429 для части IP-данных; модуль выдал Partial/Rate Limited и сохранил остальные сведения. Эта ограниченная часть геолокации не считается подтверждённой.
- urlscan ограничил анонимную историю 30 днями; достигнут предел 500 архивных записей, поэтому список поддоменов не заявляется полным.
- Актуальный www.drupal.org перенаправляет на новый хост new.drupal.org. Проверка Drupal выполнена с явным вводом нового хоста; ограничение обхода целевого сайта не отключалось.
- На shopify.com не было достаточного признака платформы магазина. Для положительной проверки Shopify выбран реальный магазин allbirds.com с cdn.shopify.com. Сигнатуры не расширялись догадками по названию домена.
- Ранее использованный путь python.org/psf/contact/ возвращает 404; проверка публичных профилей выполнена на актуальной странице /about/.

## Все сценарии

| Проверка | Результат | Секунды |
| --- | --- | ---: |
| IP: IPv4/IPv6/PTR/ASN/RDAP/geolocation/CDN | PASS | 22.51 |
| Domain: root from www.python.org/about URL | PASS | 0.7 |
| Domain: IDN bücher.de | PASS | 1.09 |
| Domain: real TCP/43 WHOIS fallback | PASS | 0.92 |
| Contacts: Python Software Foundation | PASS | 3.66 |
| Contacts: Hetzner legal page | PASS | 5.08 |
| Technology: WordPress | PASS | 2.31 |
| Technology: Joomla | PASS | 3.09 |
| Technology: Drupal | PASS | 1.66 |
| Technology: Next.js | PASS | 1.74 |
| Technology: Nuxt.js | PASS | 1.84 |
| Technology: Tilda | PASS | 3.31 |
| Technology: Shopify | PASS | 1.89 |
| Technology: jQuery | PASS | 2.09 |
| Dynamic HTML: real Chromium + JS-only page | PASS | 6.94 |
| Subdomains: passive discovery and DNS | PASS | 6.19 |
| Full Scan: example.org, shared HTTP cache | PASS | 15.16 |
| Protection: private IPv4/IPv6, zero connections | PASS | 0.0 |
| Protection: real redirect to a private address | EXTERNAL | 0.66 |
| HTTP 404: Not Found | PASS | 0.62 |
| HTTP 401: API Key Required | PASS | 0.61 |
| HTTP 429: Rate Limited and stop requests | PASS | 0.59 |
| HTTP 503: Unavailable | PASS | 0.59 |
| Real request timeout | PASS | 2.08 |
| Real robots.txt exclusion | PASS | 0.64 |
| Nonexistent domain: no fabricated results | PASS | 0.09 |
| CLI: live scan, return to menu, exit | PASS | 2.81 |
| IP: positive reverse DNS | PASS | 0.11 |
| HTTP: real redirect between public websites | PASS | 0.8 |
| CLI: SIGINT cancellation during live scan | PASS | 2.56 |

## Воспроизведение

```powershell
.\.venv\Scripts\python.exe tests/live_suite.py

# Повторить выбранные проверки, сохранив остальные результаты:
.\.venv\Scripts\python.exe tests/live_suite.py --only "WHOIS" "Contacts:"
```

Машинные результаты и свидетельства: [.runtime/live-results.json](../.runtime/live-results.json). Первоначальный прогон до исправлений: [.runtime/live-results-initial.json](../.runtime/live-results-initial.json). История повторных попыток также сохранена в previous_attempts итогового JSON.
