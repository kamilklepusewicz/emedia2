import struct
import json
import hashlib
import secrets
from pathlib import Path
from Crypto.Util.number import getPrime, inverse
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5


PLIK_KLUCZY = "klucze_rsa.json"


def analiza_bmp(sciezka):
    with open(sciezka, "rb") as f:
        dane = f.read()

    if len(dane) < 54:
        raise ValueError("Plik jest za krótki jak na BMP")
    if dane[:2] != b"BM":
        raise ValueError("To nie jest BMP")

    rozmiar = struct.unpack("<I", dane[2:6])[0]
    offset = struct.unpack("<I", dane[10:14])[0]
    dib = struct.unpack("<I", dane[14:18])[0]

    if dib < 40:
        raise ValueError("Obsługiwany jest BMP z DIB >= 40")
    if offset >= len(dane):
        raise ValueError("Offset jest poza plikiem")

    szerokosc = struct.unpack("<i", dane[18:22])[0]
    wysokosc = struct.unpack("<i", dane[22:26])[0]
    planes = struct.unpack("<H", dane[26:28])[0]
    bpp = struct.unpack("<H", dane[28:30])[0]
    kompresja = struct.unpack("<I", dane[30:34])[0]

    if planes != 1:
        print("Uwaga: planes zwykle powinno być równe 1")
    if kompresja != 0:
        print("Uwaga: plik ma kompresję albo nietypowy zapis")
    if rozmiar != len(dane):
        print("Uwaga: rozmiar w nagłówku różni się od rzeczywistego")

    return {
        "naglowek": dane[:offset],
        "masa": dane[offset:],
        "offset": offset,
        "szerokosc": szerokosc,
        "wysokosc": wysokosc,
        "bpp": bpp,
        "kompresja": kompresja
    }


def ustaw_rozmiar_bmp(dane):
    wynik = bytearray(dane)
    wynik[2:6] = struct.pack("<I", len(wynik))
    return bytes(wynik)


def generuj_klucze(bity=1024):
    print("\nGeneruję klucze RSA...")
    e = 65537

    while True:
        p = getPrime(bity // 2)
        q = getPrime(bity // 2)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if phi % e != 0:
            d = inverse(e, phi)
            break

    with open(PLIK_KLUCZY, "w", encoding="utf-8") as f:
        json.dump({
            "n": str(n),
            "e": str(e),
            "d": str(d),
            "p": str(p),
            "q": str(q),
            "bity": bity
        }, f, indent=4)

    print("Zapisano klucze:", PLIK_KLUCZY)
    print("Rozmiar n:", n.bit_length(), "bitów")


def wczytaj_klucze():
    with open(PLIK_KLUCZY, "r", encoding="utf-8") as f:
        k = json.load(f)
    return int(k["n"]), int(k["e"]), int(k["d"]), int(k["p"]), int(k["q"])


def rozmiary_blokow(n):
    rozmiar_szyfru = (n.bit_length() + 7) // 8
    rozmiar_jawny = (n.bit_length() - 1) // 8
    return rozmiar_jawny, rozmiar_szyfru


def dziel_bloki(dane, rozmiar):
    for i in range(0, len(dane), rozmiar):
        blok = dane[i:i + rozmiar]
        if len(blok) < rozmiar:
            blok += bytes(rozmiar - len(blok))
        yield blok


def xor_bajty(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def szyfruj_blok(blok, n, e, rozmiar_szyfru):
    m = int.from_bytes(blok, "big")
    if m >= n:
        raise ValueError("Blok jest za duży dla RSA")
    c = pow(m, e, n)
    return c.to_bytes(rozmiar_szyfru, "big")


def deszyfruj_blok(blok, n, d, rozmiar_jawny):
    c = int.from_bytes(blok, "big")
    m = pow(c, d, n)
    return m.to_bytes(rozmiar_jawny, "big")


def szyfruj_ecb(dane, n, e):
    rj, rs = rozmiary_blokow(n)
    wynik = bytearray()
    for blok in dziel_bloki(dane, rj):
        wynik += szyfruj_blok(blok, n, e, rs)
    return bytes(wynik), {"tryb": "ECB", "rj": rj, "rs": rs, "iv": None}


def deszyfruj_ecb(szyfrogram, n, d, dlugosc, rj, rs):
    wynik = bytearray()
    for i in range(0, len(szyfrogram), rs):
        blok = szyfrogram[i:i + rs]
        if len(blok) != rs:
            raise ValueError("Niepełny blok szyfrogramu")
        wynik += deszyfruj_blok(blok, n, d, rj)
    return bytes(wynik[:dlugosc])


def szyfruj_lancuchowo(dane, n, e):
    rj, rs = rozmiary_blokow(n)
    iv = secrets.token_bytes(rj)
    poprzedni = iv
    wynik = bytearray()

    for blok in dziel_bloki(dane, rj):
        blok = xor_bajty(blok, poprzedni)
        szyfr = szyfruj_blok(blok, n, e, rs)
        wynik += szyfr
        poprzedni = szyfr[-rj:]

    return bytes(wynik), {"tryb": "LANCUCHOWY", "rj": rj, "rs": rs, "iv": iv.hex()}


def deszyfruj_lancuchowo(szyfrogram, n, d, dlugosc, rj, rs, iv):
    poprzedni = bytes.fromhex(iv)
    wynik = bytearray()

    for i in range(0, len(szyfrogram), rs):
        blok = szyfrogram[i:i + rs]
        if len(blok) != rs:
            raise ValueError("Niepełny blok szyfrogramu")
        po_rsa = deszyfruj_blok(blok, n, d, rj)
        wynik += xor_bajty(po_rsa, poprzedni)
        poprzedni = blok[-rj:]

    return bytes(wynik[:dlugosc])


def szyfruj_bmp(sciezka, tryb):
    if not Path(PLIK_KLUCZY).exists():
        print("Najpierw wygeneruj klucze")
        return

    info = analiza_bmp(sciezka)
    n, e, d, p, q = wczytaj_klucze()

    if tryb == "ECB":
        szyfrogram, meta = szyfruj_ecb(info["masa"], n, e)
    elif tryb == "LANCUCHOWY":
        szyfrogram, meta = szyfruj_lancuchowo(info["masa"], n, e)
    else:
        raise ValueError("Nieznany tryb")

    wynik = ustaw_rozmiar_bmp(info["naglowek"] + szyfrogram)
    wejscie = Path(sciezka)
    wyjscie = wejscie.with_name(wejscie.stem + "_rsa_" + tryb.lower() + ".bmp")
    plik_info = str(wyjscie) + ".json"

    with open(wyjscie, "wb") as f:
        f.write(wynik)

    with open(plik_info, "w", encoding="utf-8") as f:
        json.dump({
            "tryb": tryb,
            "offset": info["offset"],
            "dlugosc_masy": len(info["masa"]),
            "rj": meta["rj"],
            "rs": meta["rs"],
            "iv": meta["iv"],
            "sha256_masy": hashlib.sha256(info["masa"]).hexdigest()
        }, f, indent=4)

    print("\n=== ZAPISANO ===")
    print("Plik zaszyfrowany:", wyjscie)
    print("Plik info:", plik_info)
    print("Tryb:", tryb)
    print("Masa bitowa:", len(info["masa"]))
    print("Szyfrogram:", len(szyfrogram))


def deszyfruj_bmp(sciezka):
    if not Path(PLIK_KLUCZY).exists():
        print("Brak kluczy")
        return

    plik_info = str(sciezka) + ".json"
    if not Path(plik_info).exists():
        print("Brak pliku info:", plik_info)
        return

    with open(plik_info, "r", encoding="utf-8") as f:
        meta = json.load(f)
    with open(sciezka, "rb") as f:
        dane = f.read()

    n, e, d, p, q = wczytaj_klucze()
    naglowek = dane[:meta["offset"]]
    szyfrogram = dane[meta["offset"]:]

    if meta["tryb"] == "ECB":
        masa = deszyfruj_ecb(szyfrogram, n, d, meta["dlugosc_masy"], meta["rj"], meta["rs"])
    elif meta["tryb"] == "LANCUCHOWY":
        masa = deszyfruj_lancuchowo(szyfrogram, n, d, meta["dlugosc_masy"], meta["rj"], meta["rs"], meta["iv"])
    else:
        raise ValueError("Nieznany tryb")

    wynik = ustaw_rozmiar_bmp(naglowek + masa)
    wejscie = Path(sciezka)
    wyjscie = wejscie.with_name(wejscie.stem + "_odszyfrowany.bmp")

    with open(wyjscie, "wb") as f:
        f.write(wynik)

    print("\n=== DESZYFROWANIE ===")
    print("Zapisano:", wyjscie)

    if hashlib.sha256(masa).hexdigest() == meta["sha256_masy"]:
        print("Test OK: masa bitowa po deszyfracji zgadza się z oryginałem")
    else:
        print("Test BŁĄD: masa bitowa jest inna")


def porownaj_z_biblioteka():
    if not Path(PLIK_KLUCZY).exists():
        print("Najpierw wygeneruj klucze")
        return

    n, e, d, p, q = wczytaj_klucze()
    klucz = RSA.construct((n, e, d, p, q))
    szyfr_biblioteki = PKCS1_v1_5.new(klucz.publickey())

    tekst = b"test RSA"
    biblioteka_1 = szyfr_biblioteki.encrypt(tekst)
    biblioteka_2 = szyfr_biblioteki.encrypt(tekst)

    rj, rs = rozmiary_blokow(n)
    blok = tekst + bytes(rj - len(tekst))
    moj_1 = szyfruj_blok(blok, n, e, rs)
    moj_2 = szyfruj_blok(blok, n, e, rs)

    print("\n=== PORÓWNANIE Z BIBLIOTEKĄ ===")
    print("Mój RSA 1:", moj_1[:32].hex())
    print("Mój RSA 2:", moj_2[:32].hex())
    print("Biblioteka 1:", biblioteka_1[:32].hex())
    print("Biblioteka 2:", biblioteka_2[:32].hex())


def menu():
    while True:
        print("\n===== RSA BMP =====")
        print("1. Generuj klucze")
        print("2. Analizuj BMP")
        print("3. Szyfruj ECB")
        print("4. Szyfruj trybem łańcuchowym")
        print("5. Deszyfruj")
        print("6. Porównaj z biblioteką")
        print("0. Koniec")

        wybor = input("Wybór: ").strip()

        if wybor == "1":
            bity = input("Rozmiar klucza, Enter = 1024: ").strip()
            generuj_klucze(int(bity) if bity else 1024)
        elif wybor == "2":
            szyfruj_bmp(input("BMP: ").strip(), "ECB")
        elif wybor == "3":
            szyfruj_bmp(input("BMP: ").strip(), "LANCUCHOWY")
        elif wybor == "4":
            deszyfruj_bmp(input("Zaszyfrowany BMP: ").strip())
        elif wybor == "5":
            porownaj_z_biblioteka()
        elif wybor == "0":
            break
        else:
            print("Nieznana opcja")


if __name__ == "__main__":
    menu()