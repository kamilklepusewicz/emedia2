import struct
import json
import secrets
import hashlib
from pathlib import Path

def analiza_bmp(sciezka):
    with open(sciezka, 'rb') as f:
        dane = f.read()
        if len(dane) < 54:
            raise ValueError("To nie jest plik BMP z podstawowym nagłówkiem")
        sygnatura = dane[0:2]
        if sygnatura != b"BM":
            raise ValueError("To nie jest plik BMP")
        offset = struct.unpack("<I", dane[10:14])[0]
        rozmiar_pliku = struct.unpack("<I", dane[2:6])[0]      # rozmiar pliku
        rozmiar_DIB = struct.unpack("<I", dane[14:18])[0]    # rozmiar DIB
        if rozmiar_DIB < 40:
            raise ValueError("Ten program obsługuje BMP z nagłówkiem DIB >= 40 bajtów")
        szerokosc = struct.unpack("<i", dane[18:22])[0]    # szerokość
        wysokosc = struct.unpack("<i", dane[22:26])[0]    # wysokość
        planes = struct.unpack("<H", dane[26:28])[0]    # planes
        bpp = struct.unpack("<H", dane[28:30])[0]    # bpp
        kompresja = struct.unpack("<I", dane[30:34])[0]    # kompresja
        naglowek = dane[:offset]
        masa = dane[offset:]

        print(f"Rozmiar pliku: {rozmiar_pliku}")
        print(f"Offset pikseli: {offset}")
        print(f"Rozmiar DIB {rozmiar_DIB}")
        print(f"Szerokość: {szerokosc}")
        print(f"Wysokość: {wysokosc}")
        print(f"Planes: {planes}")
        print(f"BPP: {bpp}")
        print(f"Kompresja: {kompresja}")
        print(f"Długość nagłówka: {len(naglowek)}")
        print(f"Długość masy bitowej: {len(masa)}")

        return {
            "dane": dane,
            "naglowek": naglowek,
            "masa": masa,
            "offset": offset,
            "szerokosc": szerokosc,
            "wysokosc": wysokosc,
            "bpp": bpp,
            "kompresja": kompresja
        }