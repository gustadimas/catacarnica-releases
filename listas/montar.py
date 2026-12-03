"""Monta as listas de vírus do CataCarniça a partir do abuse.ch (dados CC0).

Gera, na pasta de saída:
  listas.zip     -> mb-sha256.ccb, tf-sha256.ccb, tf-servidores.txt, mb-certificados.txt, manifesto.json
  novidades.zip  -> mb-novos.txt, tf-novos.txt (últimos 30 dias), tf-servidores.txt, mb-certificados.txt, manifesto.json
  manifesto.json
A chave do abuse.ch vem do segredo ABUSE_CH_KEY e nunca é gravada nem impressa.
"""
import csv
import datetime as dt
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import time
import zipfile

KEY = os.environ.get("ABUSE_CH_KEY", "").strip()
MB = "https://mb-api.abuse.ch/v2/files/exports/{k}/{f}"
TF = "https://threatfox-api.abuse.ch/v2/files/exports/{k}/{f}"
JANELA_NOVOS = dt.timedelta(days=30)


def baixar(url_modelo, arquivo, destino):
    """Baixa com o curl: retoma de onde parou se a conexão cair (o abuse.ch conta downloads parciais no limite do dia)."""
    url = url_modelo.format(k=KEY, f=arquivo)
    for tentativa in range(6):
        r = subprocess.run(["curl", "-fsS", "-L", "--http1.1", "-A", "CataCarnica-listas/1", "--connect-timeout", "30",
                            "--max-time", "1200", "-C", "-", "-o", destino, url], capture_output=True, text=True)
        if r.returncode == 0:
            return destino
        msg = (r.stderr or "").replace(KEY, "****") if KEY else r.stderr
        print(f"falha ao baixar {arquivo} (tentativa {tentativa + 1}, código {r.returncode}): {msg.strip()}", file=sys.stderr)
        if r.returncode == 22 and os.path.exists(destino) and "416" not in (r.stderr or ""):
            os.remove(destino)  # erro HTTP: recomeça do zero
        time.sleep(15 * (tentativa + 1))
    raise SystemExit(f"não deu para baixar {arquivo}")


def linhas(caminho):
    """Linhas de texto de um .csv ou do maior .csv/.txt dentro de um .zip."""
    with open(caminho, "rb") as f:
        zipado = f.read(4) == b"PK\x03\x04"
    if zipado:
        z = zipfile.ZipFile(caminho)
        nome = max((i for i in z.infolist() if i.filename.lower().endswith((".csv", ".txt"))), key=lambda i: i.file_size).filename
        with z.open(nome) as bruto:
            yield from io.TextIOWrapper(bruto, encoding="utf-8", errors="replace")
    else:
        with open(caminho, encoding="utf-8", errors="replace") as f:
            yield from f


def registros(caminho):
    """(cabeçalho, linha) de um CSV do abuse.ch: cabeçalho comentado com #, campos entre aspas com espaço depois da vírgula."""
    cab = None
    for l in linhas(caminho):
        t = l.strip()
        if not t:
            continue
        if t.startswith("#"):
            corpo = t.lstrip("#").strip()
            if corpo.startswith('"') and ("sha256_hash" in corpo or "ioc_value" in corpo):
                cab = next(csv.reader([corpo], skipinitialspace=True))
            continue
        campos = next(csv.reader([t], skipinitialspace=True))
        if cab is None and campos and campos[0] in ("time_stamp_utc", "first_seen_utc"):
            cab = campos
            continue
        yield cab, campos


def data(texto):
    try:
        return dt.datetime.strptime(texto[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def hexa(v):
    v = v.strip().lower()
    return bytes.fromhex(v) if len(v) == 64 and all(c in "0123456789abcdef" for c in v) else None


def ccb(hashes, caminho, data_fonte):
    corpo = b"".join(sorted(hashes))
    cab = bytearray(64)
    cab[0:4] = b"CCH1"
    struct.pack_into("<H", cab, 4, 1)
    cab[6] = 1
    cab[7] = 32
    struct.pack_into("<q", cab, 8, len(hashes))
    struct.pack_into("<q", cab, 16, int(data_fonte.timestamp()))
    struct.pack_into("<q", cab, 24, int(time.time()))
    cab[32:64] = hashlib.sha256(corpo).digest()
    with open(caminho, "wb") as f:
        f.write(cab)
        f.write(corpo)


def main(saida):
    if not KEY:
        raise SystemExit("ABUSE_CH_KEY não definido")
    os.makedirs(saida, exist_ok=True)
    agora = dt.datetime.now(dt.timezone.utc)
    corte = agora - JANELA_NOVOS
    tmp = os.path.join(saida, "baixados")
    os.makedirs(tmp, exist_ok=True)

    # MalwareBazaar: todos os SHA-256
    mb, mb_novos = set(), set()
    for cab, c in registros(baixar(MB, "full.csv.zip", os.path.join(tmp, "mb.zip"))):
        i = cab.index("sha256_hash") if cab and "sha256_hash" in cab else 1
        if i < len(c) and (h := hexa(c[i])):
            mb.add(h)
            if (d := data(c[0])) and d >= corte:
                mb_novos.add(h)
    # as recentes cobrem o que a completa (gerada de hora em hora) ainda não tem
    for cab, c in registros(baixar(MB, "recent.csv", os.path.join(tmp, "mbr.csv"))):
        i = cab.index("sha256_hash") if cab and "sha256_hash" in cab else 1
        if i < len(c) and (h := hexa(c[i])):
            mb.add(h)
            mb_novos.add(h)

    # ThreatFox: servidores (ip:porta) e hashes
    tf, tf_novos, servidores = set(), set(), {}
    for cab, c in registros(baixar(TF, "full.csv.zip", os.path.join(tmp, "tf.zip"))):
        iv = cab.index("ioc_value") if cab and "ioc_value" in cab else 2
        it = cab.index("ioc_type") if cab and "ioc_type" in cab else 3
        im = cab.index("malware_printable") if cab and "malware_printable" in cab else 7
        if max(iv, it) >= len(c):
            continue
        tipo, valor = c[it].strip(), c[iv].strip()
        if tipo == "ip:port" and ":" in valor:
            servidores[valor] = c[im].strip() if im < len(c) else ""
        elif tipo == "sha256_hash" and (h := hexa(valor)):
            tf.add(h)
            if (d := data(c[0])) and d >= corte:
                tf_novos.add(h)

    # Certificados usados por vírus (CSCB)
    certs = set()
    for cab, c in registros(baixar(MB, "cscb.csv", os.path.join(tmp, "cscb.csv"))):
        cols = [i for i, n in enumerate(cab or []) if ("thumbprint" in n and "algorithm" not in n) or "serial" in n]
        for i in cols:
            if i < len(c):
                v = "".join(ch for ch in c[i].lower() if ch in "0123456789abcdef")
                if len(v) >= 8:
                    certs.add(v)

    if len(mb) < 100_000 or len(servidores) < 100:
        raise SystemExit(f"listas pequenas demais (mb={len(mb)}, servidores={len(servidores)}): nada publicado")

    manifesto = {
        "versao": 1,
        "gerado": agora.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mb": len(mb), "tf": len(tf), "servidores": len(servidores), "certificados": len(certs),
        "mbNovos": len(mb_novos), "tfNovos": len(tf_novos), "janelaNovosDias": JANELA_NOVOS.days,
    }
    texto_serv = "".join(f"{k}\t{v}\n" for k, v in sorted(servidores.items()))
    texto_certs = "".join(f"{v}\n" for v in sorted(certs))
    ccb(mb, os.path.join(tmp, "mb-sha256.ccb"), agora)
    ccb(tf, os.path.join(tmp, "tf-sha256.ccb"), agora)
    with zipfile.ZipFile(os.path.join(saida, "listas.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.write(os.path.join(tmp, "mb-sha256.ccb"), "mb-sha256.ccb")
        z.write(os.path.join(tmp, "tf-sha256.ccb"), "tf-sha256.ccb")
        z.writestr("tf-servidores.txt", texto_serv)
        z.writestr("mb-certificados.txt", texto_certs)
        z.writestr("manifesto.json", json.dumps(manifesto, indent=1))
    with zipfile.ZipFile(os.path.join(saida, "novidades.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("mb-novos.txt", "".join(h.hex() + "\n" for h in sorted(mb_novos)))
        z.writestr("tf-novos.txt", "".join(h.hex() + "\n" for h in sorted(tf_novos)))
        z.writestr("tf-servidores.txt", texto_serv)
        z.writestr("mb-certificados.txt", texto_certs)
        z.writestr("manifesto.json", json.dumps(manifesto, indent=1))
    with open(os.path.join(saida, "manifesto.json"), "w", encoding="utf-8") as f:
        json.dump(manifesto, f, indent=1)
    for n in os.listdir(tmp):
        os.remove(os.path.join(tmp, n))
    os.rmdir(tmp)
    print(json.dumps(manifesto))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "saida")
