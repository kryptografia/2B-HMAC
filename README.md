# Split HMAC

Implementacja HMAC-SHA256 od zera (bez `hashlib`, `hmac`, `struct`) z modyfikacją: wiadomość jest dzielona bajt po bajcie na dwie części, które są podpisywane osobno.

## Schemat

```
part1 = bajty parzyste,  part2 = bajty nieparzyste

K1, K2, K3 = HMAC(K, "part-1"), HMAC(K, "part-2"), HMAC(K, "combine")

T1  = HMAC(K1, part1)
T2  = HMAC(K2, part2)
tag = HMAC(K3, T1 || T2)
```

Proste sklejenie `T1 || T2` pozwala podrobić podpis przez zamianę części dwóch wiadomości. Końcowy HMAC wiąże obie części ze sobą.

## Użycie

```bash
python3 split_hmac.py <klucz> <wiadomość>
```

## Testy

```bash
python3 -m unittest -v
```
