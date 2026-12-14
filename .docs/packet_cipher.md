# Szyfrowanie pakietów VPN (`infra/cipher`)

### Co zostało zrobione

* **Warstwa szyfrowania pakietów (`infra/cipher`):** zaimplementowano dwukierunkowe szyfrowanie i uwierzytelnianie pakietów danych z użyciem AES-256-GCM ze standardowej biblioteki Go (bez zewnętrznych zależności).
* **Ochrona anti-replay:** dodano mechanizm ochrony przed powtarzaniem pakietów z oknem przesuwnym (64 pakiety), który odrzuca duplikaty i przestarzałe ramki, a jednocześnie toleruje pakiety UDP docierające poza kolejnością.
* **Kontrakty domenowe (`domain/crypto.go`):** zdefiniowano interfejsy (`PacketCipher`, `KeyProvider`), strukturę kluczy sesyjnych (`SessionKeys`) i błędy domenowe — gotowe pod integrację z tunelem oraz docelową wymianą kluczy (handshake).
* **Generator kluczy testowych:** dodano dostawcę statycznych kluczy (`StaticKeyProvider`) oraz generator losowych par kluczy klient–serwer (`GenerateTestKeyPair`) na potrzeby testów i wstępnej integracji.

---

### Jak to przetestować

W głównym katalogu projektu uruchom:

```bash
go test -v ./tests/...
```

Opcjonalnie z detektorem wyścigów (`-race`):

```bash
go test -v -race ./tests/...
```

Testy w `tests/cipher_test.go` weryfikują następujące scenariusze:
* **Dwukierunkowy przesył (round-trip):** szyfrowanie i odszyfrowywanie w obie strony (klient ↔ serwer) dla pustego ładunku oraz pakietu o rozmiarze MTU (1420 B).
* **Błędne pakiety:** odrzucanie pakietów zbyt krótkich, z nieprawidłowym typem oraz niezgodnym identyfikatorem sesji.
* **Manipulacja pakietem (tampering):** zmiana pojedynczego bitu w typie, ID sesji, liczniku, szyfrogramie lub tagu kończy się błędem i nie przesuwa okna anti-replay.
* **Ochrona anti-replay:** odrzucanie duplikatów (w tym pierwszego pakietu z licznikiem 0), poprawne przyjmowanie pakietów poza kolejnością w oknie 64 pakietów, odrzucanie duplikatów pakietów odebranych poza kolejnością, odrzucanie pakietów starszych niż 64 względem najnowszego oraz obsługę skoku licznika o co najmniej 64.
* **Współbieżność:** równoległe wywołania `Seal` i `Open` z wielu goroutines.
