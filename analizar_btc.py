import glob
import hashlib
import re
from datetime import datetime, timezone

import pefile


def extraer_cadenas(datos: bytes, min_len: int = 5) -> list[str]:
    patron = re.compile(rb"[\x20-\x7E]{" + str(min_len).encode() + rb",}")
    return [m.group(0).decode("ascii", errors="ignore") for m in patron.finditer(datos)]


def analizar_binario(ruta: str) -> None:
    with open(ruta, "rb") as f:
        datos = f.read()

    sha256 = hashlib.sha256(datos).hexdigest()
    print("\n" + "=" * 65)
    print(f"ARCHIVO : {ruta}")
    print(f"SHA-256 : {sha256}")
    print("=" * 65)

    try:
        pe = pefile.PE(data=datos)
    except pefile.PEFormatError as e:
        print(f"[!] Error de formato PE: {e}")
        return

    ts = pe.FILE_HEADER.TimeDateStamp
    fecha_utc = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    os_ver = f"{pe.OPTIONAL_HEADER.MajorOperatingSystemVersion}.{pe.OPTIONAL_HEADER.MinorOperatingSystemVersion}"
    sub_ver = f"{pe.OPTIONAL_HEADER.MajorSubsystemVersion}.{pe.OPTIONAL_HEADER.MinorSubsystemVersion}"
    linker = f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}"

    print(f"Timestamp PE (UTC) : {fecha_utc} ({hex(ts)})")
    print(f"OS / Subsystem     : {os_ver} / {sub_ver}")
    print(f"Linker Version     : {linker}")

    secciones = [s.Name.decode("utf-8", errors="ignore").strip("\x00") for s in pe.sections]
    print(f"Secciones          : {', '.join(secciones)}")

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        dlls = [e.dll.decode("utf-8", errors="ignore") for e in pe.DIRECTORY_ENTRY_IMPORT]
        print(f"DLLs importadas    : {', '.join(dlls)}")

    cadenas = extraer_cadenas(datos, min_len=5)
    patrones = {
        "GCC / MinGW": re.compile(r"(GCC:|mingw|crt2\.o|libgcc|__mingw)", re.I),
        "wxWidgets": re.compile(r"(wxWidgets|wxMSW|2\.8\.\d+)", re.I),
        "Berkeley DB": re.compile(r"(Berkeley DB|Sleepycat|4\.7\.\d+)", re.I),
        "OpenSSL": re.compile(r"(OpenSSL\s+\d+\.\d+\.\d+[a-z]?)", re.I),
    }

    for etiqueta, regex in patrones.items():
        hallazgos = sorted({c for c in cadenas if regex.search(c)})
        print(f"\n  [{etiqueta}] ({len(hallazgos)} coincidencias):")
        for h in hallazgos[:10]:
            print(f"    * {h[:95]}")


if __name__ == "__main__":
    ejecutables = sorted(glob.glob("**/*.exe", recursive=True))
    if not ejecutables:
        print("[!] No se encontro ningun archivo .exe en el repositorio.")
    else:
        for exe in ejecutables:
            analizar_binario(exe)