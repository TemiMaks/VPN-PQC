# Test tunelu VPN-PQC w WSL2

**Data testu:** 6 grudnia 2026 r.

Test wykonano na jednym komputerze z Ubuntu w WSL2 i Go 1.27.4, na gałęzi `feat/classic-handshake`. Klient działał w osobnej przestrzeni sieciowej `client-ns`. Konfiguracja i instrukcja uruchomienia znajdują się w [wymiana_kluczy.md](wymiana_kluczy.md).

| Rola | Adres transportowy | Adres w tunelu |
| --- | --- | --- |
| Serwer | `192.168.100.1:9999` (`veth-host`) | `10.8.0.1/24` (`tun0`) |
| Klient | `192.168.100.2` (`veth-client`) | `10.8.0.2/24` (`tun1`) |

## Ustanowienie sesji

Rzeczywiste logi serwera i klienta:

```text
Serwer:
2026/12/06 20:03:51 [+] Interfejs tun0 gotowy i podniesiony z adresem 10.8.0.1/24!
2026/12/06 20:03:51 [*] Serwer VPN nasłuchuje na UDP port 9999
2026/12/06 20:03:57 [+] Ustanowiono uwierzytelnioną sesję

Klient:
2026/12/06 20:03:57 [+] Interfejs tun1 gotowy i podniesiony z adresem 10.8.0.2/24!
2026/12/06 20:03:57 [*] Klient VPN połączony z 192.168.100.1:9999
2026/12/06 20:03:57 [+] Ustanowiono uwierzytelnioną sesję
```

Obie strony zakończyły handshake i uruchomiły komunikację z wykorzystaniem uzgodnionych kluczy sesyjnych.

## Ping przez tunel

```bash
sudo ip netns exec client-ns ping -c 4 10.8.0.1
```

Wynik drugiej serii testowej:

```text
PING 10.8.0.1 (10.8.0.1) 56(84) bytes of data.
64 bytes from 10.8.0.1: icmp_seq=1 ttl=64 time=0.289 ms
64 bytes from 10.8.0.1: icmp_seq=2 ttl=64 time=0.314 ms
64 bytes from 10.8.0.1: icmp_seq=3 ttl=64 time=0.367 ms
64 bytes from 10.8.0.1: icmp_seq=4 ttl=64 time=0.280 ms

--- 10.8.0.1 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3079ms
rtt min/avg/max/mdev = 0.280/0.312/0.367/0.033 ms
```

W obu seriach otrzymano 4/4 odpowiedzi (0% strat). Średnie opóźnienie wyniosło odpowiednio 0,321 ms i 0,312 ms. Są to wyniki lokalnego testu WSL2, nie pomiar wydajności na Azure.

## Przechwycenie pakietów

### ICMP na interfejsie TUN

```bash
sudo tcpdump -nn -i tun0 -c 8 icmp
```

Zapis pierwszej serii, godz. 20:04:

```text
20:04:13.870775 IP 10.8.0.2 > 10.8.0.1: ICMP echo request, id 3515, seq 1, length 64
20:04:13.870790 IP 10.8.0.1 > 10.8.0.2: ICMP echo reply, id 3515, seq 1, length 64
20:04:14.878778 IP 10.8.0.2 > 10.8.0.1: ICMP echo request, id 3515, seq 2, length 64
20:04:14.878791 IP 10.8.0.1 > 10.8.0.2: ICMP echo reply, id 3515, seq 2, length 64
20:04:15.902757 IP 10.8.0.2 > 10.8.0.1: ICMP echo request, id 3515, seq 3, length 64
20:04:15.902783 IP 10.8.0.1 > 10.8.0.2: ICMP echo reply, id 3515, seq 3, length 64
20:04:16.926761 IP 10.8.0.2 > 10.8.0.1: ICMP echo request, id 3515, seq 4, length 64
20:04:16.926775 IP 10.8.0.1 > 10.8.0.2: ICMP echo reply, id 3515, seq 4, length 64
8 packets captured
8 packets received by filter
0 packets dropped by kernel
```

Na `tun0` widoczne są cztery zapytania ICMP i cztery odpowiedzi pomiędzy adresami wewnętrznymi VPN-a. To oczekiwane: pakiety po odebraniu i odszyfrowaniu są przekazywane do TUN.

### UDP na interfejsie sieciowym

```bash
sudo tcpdump -nn -i veth-host -c 8 'udp port 9999 and udp[4:2] = 121'
```

Zapis drugiej serii w tej samej sesji, godz. 20:07:

```text
20:07:12.023366 IP 192.168.100.2.50762 > 192.168.100.1.9999: UDP, length 113
20:07:12.023529 IP 192.168.100.1.9999 > 192.168.100.2.50762: UDP, length 113
20:07:13.054732 IP 192.168.100.2.50762 > 192.168.100.1.9999: UDP, length 113
20:07:13.054848 IP 192.168.100.1.9999 > 192.168.100.2.50762: UDP, length 113
20:07:14.078675 IP 192.168.100.2.50762 > 192.168.100.1.9999: UDP, length 113
20:07:14.078838 IP 192.168.100.1.9999 > 192.168.100.2.50762: UDP, length 113
20:07:15.102781 IP 192.168.100.2.50762 > 192.168.100.1.9999: UDP, length 113
20:07:15.102916 IP 192.168.100.1.9999 > 192.168.100.2.50762: UDP, length 113
8 packets captured
8 packets received by filter
0 packets dropped by kernel
```

Zamiast bezpośrednich pakietów ICMP na `veth-host` widoczne są ramki UDP przesyłane w obu kierunkach. Ich długość jest zgodna z [formatem ramki AES-GCM](../infra/cipher/aesgcm.go):

- 56 B danych pinga + 8 B nagłówka ICMP + 20 B nagłówka IPv4 = 84 B pakietu IP.
- 84 B + 13 B nagłówka ramki VPN + 16 B znacznika GCM = 113 B danych UDP.
- Filtr `121` uwzględnia dodatkowo 8 B nagłówka UDP, aby wybrać pakiety o rozmiarze używanym w tym teście.

## Wniosek

Test potwierdził ustanowienie uwierzytelnionej sesji i komunikację przez kompletny tunel VPN. Liczba pakietów i ich długości są zgodne z oczekiwaniami, a oba testy ping zakończyły się bez utraty pakietów. Przechwycenia potwierdzają działanie transportu i enkapsulacji, ale same nie stanowią dowodu bezpieczeństwa kryptografii.
