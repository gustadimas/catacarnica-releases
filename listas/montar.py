"""Monta as listas de vírus do CataCarniça a partir do abuse.ch (dados CC0).

Gera, na pasta de saída:
  listas.zip     -> mb-sha256.ccb, tf-sha256.ccb, tf-servidores.txt, mb-certificados.txt, manifesto.json
  novidades.zip  -> mb-novos.txt, tf-novos.txt (últimos 30 dias), tf-servidores.txt, mb-certificados.txt, manifesto.json
  manifesto.json (também leva o driver NVIDIA mais novo e os servidores da Valve em São Paulo, para o app)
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


def baixar(url_modelo, arquivo, destino, tentativas=4):
    """Baixa com o curl: retoma de onde parou se a conexão cair (o abuse.ch conta downloads parciais no limite do dia)."""
    url = url_modelo.format(k=KEY, f=arquivo)
    for tentativa in range(tentativas):
        r = subprocess.run(["curl", "-fsS", "-L", "--http1.1", "-A", "CataCarnica-listas/1", "--connect-timeout", "30",
                            "--max-time", "1200", "-C", "-", "-o", destino, url], capture_output=True, text=True)
        if r.returncode == 0:
            return destino
        msg = (r.stderr or "").replace(KEY, "****") if KEY else r.stderr
        print(f"falha ao baixar {arquivo} (tentativa {tentativa + 1}, código {r.returncode}): {msg.strip()}", file=sys.stderr)
        if "429" in (r.stderr or ""):
            break  # limite do dia no abuse.ch: insistir só piora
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


def ler_ccb(dados):
    if len(dados) < 64 or dados[:4] != b"CCH1":
        return set()
    n = struct.unpack_from("<q", dados, 8)[0]
    corpo = dados[64:64 + 32 * n]
    if len(corpo) != 32 * n or hashlib.sha256(corpo).digest() != dados[32:64]:
        return set()
    return {corpo[i:i + 32] for i in range(0, len(corpo), 32)}


def anterior(caminho):
    """Lista publicada ontem (para somar as novidades sem baixar a completa todo dia)."""
    r = {"mb": set(), "tf": set(), "datas": {}, "completa": False}
    if not caminho or not os.path.exists(caminho):
        return r
    try:
        with zipfile.ZipFile(caminho) as z:
            nomes = set(z.namelist())
            if "mb-sha256.ccb" in nomes:
                r["mb"] = ler_ccb(z.read("mb-sha256.ccb"))
            if "tf-sha256.ccb" in nomes:
                r["tf"] = ler_ccb(z.read("tf-sha256.ccb"))
            if "datas.txt" in nomes:
                for l in z.read("datas.txt").decode().splitlines():
                    p = l.split(",")
                    if len(p) == 3 and (h := hexa(p[1])):
                        r["datas"][(p[0], h)] = p[2]
            if "manifesto.json" in nomes:
                r["completa"] = bool(json.loads(z.read("manifesto.json")).get("completa", False))
    except (zipfile.BadZipFile, OSError, ValueError) as e:
        print(f"lista anterior ilegível: {e}", file=sys.stderr)
    return r


NVIDIA = ("https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php"
          "?func=DriverManualLookup&psid=127&pfid=1022&osID=57&languageCode=1033&isWHQL=1&dch=1&sort1=0&numberOfResults=1")
SDR = "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730"


def json_de(url):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "catacarnica-listas"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def extras():
    """Driver Game Ready mais novo (o mesmo serviço do site da NVIDIA) e relays da Valve em São Paulo (CS2).
    Falha aqui nunca impede as listas de vírus: o campo só fica de fora."""
    r = {}
    try:
        d = json_de(NVIDIA)["IDS"][0]["downloadInfo"]
        versao = d.get("Version", "")
        url = d.get("DetailsURL", "")
        quando = dt.datetime.strptime(d.get("ReleaseDateTime", ""), "%a %b %d, %Y").strftime("%Y-%m-%d")
        if versao.replace(".", "").isdigit() and url.startswith("https://www.nvidia.com/"):
            r["nvidia"] = {"versao": versao, "data": quando, "url": url}
    except Exception as e:  # noqa: BLE001 - serviço não oficial; qualquer mudança só tira o campo
        print(f"driver NVIDIA: {e}", file=sys.stderr)
    try:
        pops = json_de(SDR)["pops"]
        ips = sorted({x["ipv4"] for x in pops.get("gru", {}).get("relays", []) if x.get("ipv4")})
        if ips:
            r["saoPaulo"] = ips[:8]
    except Exception as e:  # noqa: BLE001
        print(f"servidores de São Paulo: {e}", file=sys.stderr)
    return r


def tentar(url_modelo, arquivo, destino, tentativas):
    try:
        return baixar(url_modelo, arquivo, destino, tentativas)
    except SystemExit as e:
        print(str(e), file=sys.stderr)
        return None


def main(saida, caminho_anterior=None):
    if not KEY:
        raise SystemExit("ABUSE_CH_KEY não definido")
    os.makedirs(saida, exist_ok=True)
    agora = dt.datetime.now(dt.timezone.utc)
    hoje = agora.strftime("%Y-%m-%d")
    corte = (agora - JANELA_NOVOS).strftime("%Y-%m-%d")
    tmp = os.path.join(saida, "baixados")
    os.makedirs(tmp, exist_ok=True)
    ant = anterior(caminho_anterior)
    datas = {k: v for k, v in ant["datas"].items() if v >= corte}  # (fonte, hash) -> dia em que entrou

    def novo(fonte, h, dia):
        datas.setdefault((fonte, h), dia)

    # MalwareBazaar: completa só para começar e uma vez por semana (o abuse.ch limita a completa por dia); nos outros dias, as recentes.
    mb = set(ant["mb"])
    completa = ant["completa"]
    if not completa or agora.weekday() == 6 or os.environ.get("FORCAR_COMPLETA") == "1":
        arq = tentar(MB, "full.csv.zip", os.path.join(tmp, "mb.zip"), 2)
        if arq:
            cheia = set()
            for cab, c in registros(arq):
                i = cab.index("sha256_hash") if cab and "sha256_hash" in cab else 1
                if i < len(c) and (h := hexa(c[i])):
                    cheia.add(h)
                    if (d := data(c[0])) and d.strftime("%Y-%m-%d") >= corte and h not in mb:
                        novo("mb", h, d.strftime("%Y-%m-%d"))
            if len(cheia) >= 100_000:
                mb |= cheia
                completa = True
            os.remove(arq)
    arq = tentar(MB, "recent.csv", os.path.join(tmp, "mbr.csv"), 4)
    if arq:
        for cab, c in registros(arq):
            i = cab.index("sha256_hash") if cab and "sha256_hash" in cab else 1
            if i < len(c) and (h := hexa(c[i])):
                if h not in mb:
                    novo("mb", h, hoje)
                mb.add(h)

    # ThreatFox: servidores (ip:porta) e hashes; a completa é pequena (6 meses); se falhar, as recentes.
    tf, servidores = set(ant["tf"]), {}
    arq = tentar(TF, "full.csv.zip", os.path.join(tmp, "tf.zip"), 2) or tentar(TF, "recent.csv", os.path.join(tmp, "tfr.csv"), 4)
    if arq:
        for cab, c in registros(arq):
            iv = cab.index("ioc_value") if cab and "ioc_value" in cab else 2
            it = cab.index("ioc_type") if cab and "ioc_type" in cab else 3
            im = cab.index("malware_printable") if cab and "malware_printable" in cab else 7
            if max(iv, it) >= len(c):
                continue
            tipo, valor = c[it].strip(), c[iv].strip()
            if tipo == "ip:port" and ":" in valor:
                servidores[valor] = c[im].strip() if im < len(c) else ""
            elif tipo == "sha256_hash" and (h := hexa(valor)):
                if h not in tf:
                    novo("tf", h, hoje)
                tf.add(h)

    # Certificados usados por vírus (CSCB)
    certs = set()
    arq = tentar(MB, "cscb.csv", os.path.join(tmp, "cscb.csv"), 4)
    if arq:
        for cab, c in registros(arq):
            cols = [i for i, n in enumerate(cab or []) if ("thumbprint" in n and "algorithm" not in n) or "serial" in n]
            for i in cols:
                if i < len(c):
                    v = "".join(ch for ch in c[i].lower() if ch in "0123456789abcdef")
                    if len(v) >= 8:
                        certs.add(v)

    if not mb or not servidores:
        raise SystemExit(f"listas vazias (mb={len(mb)}, servidores={len(servidores)}): nada publicado")

    mb_novos = sorted(h for (f, h), d in datas.items() if f == "mb")
    tf_novos = sorted(h for (f, h), d in datas.items() if f == "tf")
    manifesto = {
        "versao": 1,
        "gerado": agora.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "completa": completa,
        "mb": len(mb), "tf": len(tf), "servidores": len(servidores), "certificados": len(certs),
        "mbNovos": len(mb_novos), "tfNovos": len(tf_novos), "janelaNovosDias": JANELA_NOVOS.days,
    }
    manifesto.update(extras())
    texto_serv = "".join(f"{k}\t{v}\n" for k, v in sorted(servidores.items()))
    texto_certs = "".join(f"{v}\n" for v in sorted(certs))
    texto_datas = "".join(f"{f},{h.hex()},{d}\n" for (f, h), d in sorted(datas.items()))
    ccb(mb, os.path.join(tmp, "mb-sha256.ccb"), agora)
    ccb(tf, os.path.join(tmp, "tf-sha256.ccb"), agora)
    with zipfile.ZipFile(os.path.join(saida, "listas.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.write(os.path.join(tmp, "mb-sha256.ccb"), "mb-sha256.ccb")
        z.write(os.path.join(tmp, "tf-sha256.ccb"), "tf-sha256.ccb")
        z.writestr("tf-servidores.txt", texto_serv)
        z.writestr("mb-certificados.txt", texto_certs)
        z.writestr("datas.txt", texto_datas)
        z.writestr("manifesto.json", json.dumps(manifesto, indent=1))
    with zipfile.ZipFile(os.path.join(saida, "novidades.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("mb-novos.txt", "".join(h.hex() + "\n" for h in mb_novos))
        z.writestr("tf-novos.txt", "".join(h.hex() + "\n" for h in tf_novos))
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
    main(sys.argv[1] if len(sys.argv) > 1 else "saida", sys.argv[2] if len(sys.argv) > 2 else None)
