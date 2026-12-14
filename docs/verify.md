# Проверка работающей установки

Выполняйте проверки после установки [туннелей и WARP](exit.md) и [маршрутизации на РФ](ru.md). Живой тест удобнее делать с отдельного устройства с обычным клиентским профилем. Для сравнения используйте новые соединения: направление уже начатого потока закреплено в conntrack.

## 1. Проверить каналы до переключения клиентов

Следующие команды проверяют поставляемый пример с IPIP, GRE и ECMP. Для своей схемы проверьте адреса и связность каждого настроенного туннеля. При использовании ECMP дополнительно проверьте группу nexthop. На каждом узле выполните:

```sh
ip -br -4 addr show dev rn-ipip
ip -br -4 addr show dev rn-gre
ip tunnel show rn-ipip
ip tunnel show rn-gre
ip nexthop get id 65100
sysctl net.ipv4.fib_multipath_hash_policy
```

На РФ адреса туннелей оканчиваются на `.1`, на зарубежном узле — на `.2`. В группе `65100` должны быть оба участника, `65101` и `65102`, с равными весами. Значение `fib_multipath_hash_policy = 1` включает учёт транспортных портов. Если интерфейсы подняты, но полезный трафик не проходит, сверяйте `local` и `remote` на обоих концах, правила фильтрации протоколов 4/47 и счётчики `ip -s link show dev rn-ipip` / `rn-gre`.

На зарубежном узле проверьте собственный маршрут и оба варианта выхода:

```sh
ip -4 route show default
wg show exit-warp latest-handshakes
curl --noproxy '*' -4fsS --max-time 8 --interface exit-warp https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|warp)='
curl --noproxy '*' -4fsS --max-time 8 https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|warp)='
sudo /usr/local/sbin/exit-health status
```

Первая проверка `curl` должна показать `warp=on` или `warp=plus`, вторая — обычный публичный адрес зарубежного узла. При доступном WARP в `warp_ingress` появятся `rn-ipip` и `rn-gre`. Внешний адрес Cloudflare может меняться.

## 2. Проверить DNS с устройства клиента

Примеры рассчитаны на `dig` и DNS-адрес профиля `172.29.172.254`. Подставьте [IPv4 вашего контейнера AmneziaDNS](../README.md#dns-в-профиле-клиента).

```sh
dig @172.29.172.254 ya.ru A
dig @172.29.172.254 example.org A +tcp
dig @172.29.172.254 cloudflare.com AAAA +noall +comments +answer
dig @172.29.172.254 cloudflare.com HTTPS +short
dig @172.29.172.254 _dns.dns.google SVCB +tcp +short
```

У первых двух запросов ожидается IPv4-ответ. В ответе AAAA — `status: NOERROR` и `ANSWER: 0`. В HTTPS/SVCB отсутствует `ipv6hint`, сохраняются остальные разрешённые параметры. Наличие `ipv4hint` зависит от того, опубликовал ли его владелец домена.

Проверьте блокировку рекламного имени по UDP и TCP. Пока имя входит в списки, первые два запроса должны вернуть `NXDOMAIN`. Третий должен вернуть `NOERROR` и `ANSWER: 0` по правилу для IPv6.

```sh
dig @172.29.172.254 pagead2.googlesyndication.com A +noall +comments
dig @172.29.172.254 pagead2.googlesyndication.com HTTPS +tcp +noall +comments
dig @172.29.172.254 pagead2.googlesyndication.com AAAA +noall +comments
```

Чтобы подтвердить выбор DNS-провайдера, наблюдайте запросы при пустом кэше или используйте новое имя в нужной зоне. Запрашивайте имена по очереди. Внешний канал зашифрован, поэтому сопоставляйте время запроса, направление и адрес назначения.

- На внешнем интерфейсе РФ должны появиться соединения на TCP/853 к `77.88.8.8` или `77.88.8.1` для имён из `CATEGORY-RU`.
- Для обычного внешнего домена на мосту Amnezia виден обмен контейнера Unbound с `1.1.1.1:853` или `1.0.0.1:853`. Пакеты уходят через `rn-ipip` или `rn-gre`; на зарубежном узле смотрите `exit-warp` при выборе wgcf и `cfw-host` при выборе MASQUE. Сниффер запускайте до запроса и ограничивайте его адресом/портом и числом пакетов.
- Выбранный адрес из ответа на `ya.ru A` можно проверить на РФ командой `nft get element inet awg_geo ru_dns_a '{ АДРЕС }'` и такой же командой для `ru_dns_b`. Подставьте фактический IPv4. Сразу после нового ответа адрес должен находиться в обоих наборах.

## 3. Проверить настоящий маршрут

На РФ снимите счётчики до и после каждой попытки:

```sh
for c in geo_ru_net geo_ru_dns geo_exit geo_ru_fallback; do
    sudo nft list counter inet awg_geo "$c"
done
```

С клиента проверяйте три разных случая:

| Тест | Что считать успехом |
|---|---|
| Соединение к адресу из `GeoIP:RU` без DNS-запроса | Увеличился `geo_ru_net`; соединение вышло по внешнему интерфейсу РФ |
| Запрос к имени из `CATEGORY-RU` с адресом вне `GeoIP:RU`, затем соединение с этим IP | Адрес появился в DNS-наборах, увеличился `geo_ru_dns`; соединение вышло из РФ |
| Соединение к публичному адресу вне обоих наборов | Увеличился `geo_exit`; пакет виден на одном из двух туннелей |

Для первого случая можно использовать `curl --resolve "ИМЯ:443:АДРЕС" "https://ИМЯ/"` с адресом из текущей базы. Для второго подберите имя по текущему `geosite/current/rules.txt`: проверьте фактический A-ответ и отсутствие IP в `ru_nets`. Классификация по IP имеет приоритет над DNS-наборами.

С клиента и с самого узла РФ выполните:

```sh
dig @1.1.1.1 whoami.cloudflare CH TXT +short
dig @1.0.0.1 whoami.cloudflare CH TXT +tcp +short
curl --noproxy '*' -4fsS --max-time 8 https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|warp)='
```

При исправных каналах ожидается выход WARP. На РФ `ip route get 1.1.1.1` без марки выводит путь до обработки пакета цепочкой nftables `output`. Доставку подтверждайте фактическим DNS/HTTPS-ответом и трафиком в туннеле. Для проверки ECMP откройте несколько десятков новых соединений с разными исходными портами и сравните счётчики обоих интерфейсов; небольшая выборка может распределиться не поровну.

## 4. Проверить автоматическое переключение

Выбор выхода и обновление endpoint можно проверить на Linux до запуска служб: `python3 -B -m unittest discover -s exit -p 'test_*.py'`. Тесты охватывают выбор выхода и DNS-восстановление прежнего числового профиля. Интеграционную проверку генерации и повторной загрузки профиля после DNS-восстановления запустите на Linux с инструментами WireGuard и правами для временных сетевых пространств: `sudo python3 -B exit/test_recover_wgcf.py`. Она использует тестовый ответ API и проверяет передачу трафика, принятие новых параметров и откат. Для проверки сквозного маршрута используйте шаги ниже.

Проводите эту проверку на тестовой установке или в согласованное окно. На зарубежном узле следующие правила блокируют исходящие локальные запросы к контрольным HTTPS-адресам по выбранному WARP-пути. Таймер реагирует на них как на отказ: выбор выхода меняется для новых клиентских соединений, а работавшие через объявленный недоступным путь потоки UDP/ICMP могут получить новую трансляцию. Элементы тестового набора истекают через две минуты.

Для проверки только переключения временно остановите таймер восстановления профиля. Иначе имитация отказа может вызвать реальный запрос к API и замену параметров WireGuard. Выполняйте следующие шаги в одной оболочке. Запомните, работал ли таймер, и дождитесь завершения текущего задания. Если есть незавершённое восстановление, сначала верните таймер в прежнее состояние и разберите журнал.

```sh
refresh_was_active=0
pause_refresh() {
    state=$(sudo systemctl show -p ActiveState --value exit-endpoint-refresh.timer) || return 1
    case "$state" in
        active)
            refresh_was_active=1
            sudo systemctl stop exit-endpoint-refresh.timer || return 1
            ;;
        inactive) ;;
        *) return 1 ;;
    esac
    while :; do
        state=$(sudo systemctl show -p ActiveState --value exit-endpoint-refresh.service) || return 1
        case "$state" in
            inactive|failed) break ;;
            activating|active|deactivating) sleep 1 ;;
            *) return 1 ;;
        esac
    done
    state=$(sudo systemctl show -p ActiveState --value exit-endpoint-refresh.timer) || return 1
    [ "$state" = inactive ] && sudo test ! -d /var/lib/exit-wgcf-recovery/pending
}

# Имя таблицы должно быть свободно.
if pause_refresh; then
    sudo nft -f - <<'NFT'
create table ip exit_probe_drill
add set ip exit_probe_drill blocked { type ifname; flags timeout; timeout 2m; }
add chain ip exit_probe_drill output { type filter hook output priority -10; policy accept; }
add rule ip exit_probe_drill output oifname @blocked ip daddr { 1.1.1.1, 1.0.0.1 } tcp dport 443 counter reject with tcp reset
NFT
else
    echo 'Не удалось приостановить восстановление. Пропустите проверку и верните таймер.' >&2
fi
```

Если таблицу создать не удалось, пропустите проверку и верните прежнее состояние таймера. Удаляйте только таблицу, которую создали сами.

На каждом шаге дождитесь следующей проверки или вызовите `sudo systemctl start exit-health.service`. Выполните `sudo /usr/local/sbin/exit-health status` на зарубежном узле и откройте **новое** соединение с клиента к `https://1.1.1.1/cdn-cgi/trace`.

| Шаг | Команда на зарубежном узле | Ожидаемый `effective_backend` | Ответ клиенту |
|---|---|---|---|
| Оба пути исправны | Старт с пустым набором | `wgcf` | `warp=on` или `plus` |
| Отказ wgcf | `sudo nft 'add element ip exit_probe_drill blocked { "exit-warp" }'` | `official` | WARP через MASQUE |
| Отказ обоих | `sudo nft 'add element ip exit_probe_drill blocked { "cfw-host" }'` | `wan` | `warp=off`, публичный IP зарубежного WAN |
| Восстановился MASQUE | `sudo nft 'delete element ip exit_probe_drill blocked { "cfw-host" }'` | `official` | WARP через MASQUE |
| Восстановился wgcf | `sudo nft flush set ip exit_probe_drill blocked` | `wgcf` | Новое соединение через WireGuard |

Для проверки фактического пути сравните счётчики `sudo nft list chain ip exit_transit nat` до и после нового соединения. В конце удалите временную таблицу и убедитесь, что монитор снова выбирает основной выход:

```sh
sudo nft delete table ip exit_probe_drill
sudo systemctl start exit-health.service
sudo /usr/local/sbin/exit-health status
```

После удаления тестовой таблицы верните прежнее состояние таймера. Если проверку пришлось прервать, сначала удалите созданную для неё таблицу `exit_probe_drill` и дождитесь успешной проверки wgcf. Если таблица не создавалась, достаточно вернуть таймер.

```sh
if [ "$refresh_was_active" = 1 ]; then
    sudo systemctl start exit-endpoint-refresh.timer
fi
```

Переключение **между серверами** проверяется отдельно. При отказе IPIP узел РФ должен выбрать GRE (`65102`), при отказе GRE — IPIP (`65101`), при потере обоих — прямой выход РФ. После восстановления обоих путей возвращается ECMP (`65100`). На РФ смотрите `/run/awg-geo/health.json`, `ip -4 route show table 61570` и журнал `awg-geo-health.service`. Его проверки используют метки `0x41570101` для IPIP и `0x41570102` для GRE.

## 5. Проверить обновления и автозапуск

```sh
# На узле РФ
systemctl list-timers awg-geo-update.timer awg-geo-health.timer awg-geo-reconcile.timer
journalctl -u awg-geo-update.service -n 20 --no-pager
cat /var/lib/awg-geo/geoip/current/metadata.json
cat /var/lib/awg-geo/geosite/current/metadata.json
```

Сценарий обновления проверяет первичный релиз, SHA-256, разбор и наличие нужной категории. В изолированном тесте переберите четыре варианта: обе базы корректны, пуст только GeoIP, пуст только GeoSite, пусты обе. Для каждого смотрите хеши файлов и фактические совпадения в DNS и nftables. При ошибке GeoSite оба накопленных DNS-набора сохраняются. Команды запуска тестов см. в [руководстве РФ](ru.md).

Для проверки холодного старта перезагружайте узлы по очереди в согласованное окно. После загрузки зарубежного узла дождитесь восстановления WARP и обоих путей с РФ. После загрузки российского узла проверьте контейнеры Amnezia, оба пути в `health.json`, службу DNS, таймеры и повторите клиентские запросы. Системный маршрут по умолчанию обоих узлов по-прежнему должен указывать на их собственный внешний интерфейс.
