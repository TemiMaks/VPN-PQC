# Wymiana kluczy i uwierzytelnianie VPN

## Co zostało zrobione?

- X25519 — ustalenie świeżego wspólnego sekretu przy każdym połączeniu.
- Ed25519 — wzajemne uwierzytelnianie klienta i serwera.
- HKDF-SHA256 — wyprowadzenie osobnych kluczy sesyjnych do wysyłania i odbierania.
- `keygen` — generowanie kluczy tożsamości i zapis do plików.
- Przekazanie kluczy sesyjnych do istniejącego AES-256-GCM i uruchomienie szyfrowanego tunelu.

Obecna wymiana kluczy i uwierzytelnianie są klasyczne, nie postkwantowe.

## Test automatyczny

Wymagany Go 1.27.4 lub nowszy. Test nie wymaga TUN ani uruchamiania VPN-a.

```bash
go test ./tests -run '^TestClassicExchange$' -v -count=1
```

Test zastępuje UDP transportem w pamięci, ale korzysta z rzeczywistego generatora kluczy, handshaku oraz AES-GCM. Sprawdza zgodność kluczy sesyjnych, szyfrowanie i odszyfrowywanie danych w obu kierunkach, świeże klucze kolejnej sesji i odrzucenie niezaufanego klucza publicznego. Oczekiwany wynik: `PASS`.

## Test całego VPN-a na jednej maszynie (Linux/WSL2)

Przygotuj sieć zgodnie z krokiem 0 w [instrukcji TUN](tun_instrukcja.md). Następnie skompiluj program i wygeneruj klucze:

```bash
CGO_ENABLED=0 GOTOOLCHAIN=auto go build -o vpn-daemon .
./vpn-daemon keygen keys-server
./vpn-daemon keygen keys-client
cp keys-client/identity.pub keys-server/peer.pub
cp keys-server/identity.pub keys-client/peer.pub
```

`keygen` tworzy nowy katalog i nie nadpisuje istniejących kluczy. Przy kolejnych uruchomieniach można używać tych samych kluczy tożsamości. Udostępniamy wyłącznie `identity.pub`; `identity.key` jest kluczem prywatnym.

**Terminal 1 — serwer:**

```bash
sudo ./vpn-daemon -mode=server -port=9999 -tun=tun0 \
  -identity=keys-server/identity.key -peer-key=keys-server/peer.pub
```

**Terminal 2 — klient (w ciągu 60 sekund od startu serwera):**

```bash
sudo ip netns exec client-ns ./vpn-daemon -mode=client \
  -server=192.168.100.1:9999 -tun=tun1 \
  -identity=keys-client/identity.key -peer-key=keys-client/peer.pub
```

Po ustanowieniu sesji pozostaw oba programy uruchomione. Aby przechwycić pakiety testowe, wykonaj poniższe polecenia w dwóch dodatkowych terminalach:

```bash
sudo tcpdump -nn -i tun0 -c 8 icmp
sudo tcpdump -nn -i veth-host -c 8 'udp port 9999 and udp[4:2] = 121'
```

**Test ping w kolejnym terminalu (po komunikacie `listening on` w tcpdump):**

```bash
sudo ip netns exec client-ns ping -c 4 10.8.0.1
```

Oczekiwany wynik: obie strony zgłaszają `Ustanowiono uwierzytelnioną sesję`, a klient otrzymuje cztery odpowiedzi na ping. Dla domyślnego pinga pakiet IP ma 84 B. Po dodaniu 29 B narzutu ramki AES-GCM dane UDP mają 113 B (121 B razem z nagłówkiem UDP). Na `tun0` oczekujemy czterech zapytań i czterech odpowiedzi ICMP, a na `veth-host` ośmiu odpowiadających im ramek UDP.

Rzeczywiste wyniki testu: [test_vpn_wsl2.md](test_vpn_wsl2.md).

## Uruchomienie na dwóch maszynach

Na obu maszynach skompiluj program i wykonaj `./vpn-daemon keygen` (domyślny katalog `keys/`). Przekaż drugiej stronie `keys/identity.pub` przez zaufany kanał, np. SSH, i zapisz otrzymany klucz jako `keys/peer.pub`. Na serwerze musi być dostępny port 9999/UDP.

```bash
# Serwer
sudo ./vpn-daemon -mode=server -port=9999

# Klient (w ciągu 60 sekund od startu serwera)
sudo ./vpn-daemon -mode=client -server=ADRES_VM:9999

# Po ustanowieniu sesji, na kliencie
ping -c 4 10.8.0.1
```
