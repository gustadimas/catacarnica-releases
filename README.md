<div align="center">

<img src="assets/icone.png" alt="Ícone do CataCarniça: um urubu dourado com um osso no bico" width="128" height="128">

# CataCarniça

**Proteção, otimização para jogos e limpeza de disco para Windows — num app só, em português, sem complicação.**

[![Última versão](https://img.shields.io/github/v/release/gustadimas/catacarnica-releases?label=vers%C3%A3o&color=0e6e73)](https://github.com/gustadimas/catacarnica-releases/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/gustadimas/catacarnica-releases/total?label=downloads&color=0e6e73)](https://github.com/gustadimas/catacarnica-releases/releases)
![Windows 10 e 11](https://img.shields.io/badge/Windows-10%20%7C%2011%20(64%20bits)-0078D4)
![Gratuito](https://img.shields.io/badge/pre%C3%A7o-gr%C3%A1tis-2e6b30)

### [⬇️ Baixar o CataCarniça](https://github.com/gustadimas/catacarnica-releases/releases/latest)

Na página da versão, em **Assets**, baixe o **`CataCarnica-Setup-…exe`**.

</div>

---

<!-- CAPTURAS: entram aqui os prints das telas reais (Início, Proteção, Otimizar jogos, Espaço em disco). -->

## O que ele faz

### 🛡️ Proteção
- **Antivírus próprio**: compara cada arquivo com listas públicas de vírus conhecidos (atualizadas todo dia), confere a assinatura digital e analisa executáveis, scripts, atalhos e macros.
- **Proteção em tempo real** com o app aberto: downloads novos, programas que abrem e conexões com servidores de vírus conhecidos.
- **Programas no PC**: o que cada programa instalado é, se é confiável, e o que abre junto com o Windows.
- **Extensões do navegador** instaladas à força e **programas indesejados**.
- Arquivo suspeito vai para **"Postos de lado"** (quarentena) — dá para devolver.
- Verificação **semanal automática**, só quando o PC está parado e sem jogo em tela cheia.

### 🎮 Otimizar para jogos
- **Otimizar PC**: taxa do monitor, plano de energia, modo de jogo, agendamento de GPU, cabo do monitor na placa certa, velocidade da memória (XMP), driver de vídeo e programas pesados abertos — com **desfazer**.
- **Otimizar jogos**: placa de vídeo certa e ajustes do driver NVIDIA **por jogo** (Steam, Epic, Riot, EA, Ubisoft, Battle.net, GOG…).
- **Sua conexão para jogos**: ping até onde cada jogo joga (CS2, Valorant, Fortnite, Apex, Dota 2…), oscilação e perda, separando problema da sua casa e da operadora.
- **FPS antes e depois**: mede a média e o 1% low das suas partidas e mostra se otimizar ajudou.
- **Modo partida**: quando o jogo abre, fecha programas pesados (Discord e chamadas ficam).

### 💾 Espaço em disco
- Mostra do que **cada disco** é feito (jogos, programas, seus arquivos, Windows, temporários).
- **Limpar sem risco**: temporários, restos do Windows Update, caches de navegador e de lançadores — cada item explica o que é e o que acontece se apagar.
- **Jogos e programas** por tamanho e último uso, **arquivos repetidos** e **arquivos esquecidos**.

### 🧰 E mais
- **Ficha do PC** com a temperatura da placa de vídeo e dos discos.
- **Atualiza sozinho**, com cada versão assinada digitalmente.
- **Registro do app** para conferir tudo o que ele fez.

## 🚫 Antitrapaças: o app não mexe

O CataCarniça **nunca** fecha, analisa como vírus ou altera antitrapaças (**FACEIT, Gamers Club, Vanguard, Easy Anti-Cheat, BattlEye, Javelin, Ricochet** e outros), nem desliga recursos de segurança do Windows que eles exigem. Ele também **não mexe nos arquivos nem nas configurações dos jogos**.

## Como instalar

1. Baixe o **`CataCarnica-Setup-…exe`** na [última versão](https://github.com/gustadimas/catacarnica-releases/releases/latest).
2. Abra o arquivo. O Windows pede permissão de administrador uma vez.
3. Clique em **Instalar**. Pronto: ele fica perto do relógio.

> **"O Windows protegeu o computador"?** O instalador ainda não tem certificado de assinatura de código pago, então o SmartScreen pode avisar na primeira vez. Clique em **Mais informações → Executar assim mesmo**. Você pode conferir o arquivo pelo `.sha256` publicado junto com cada versão.

**Requisitos:** Windows 10 ou 11, 64 bits. Não precisa instalar nada além do app.

## Atualizar e desinstalar

- **Atualizar:** o app procura versão nova sozinho (ao abrir, a cada 6 horas e pelo botão **Verificar atualizações**). Toda versão é assinada; uma versão sem assinatura válida é recusada.
- **Desinstalar:** Configurações do Windows → Aplicativos → CataCarniça → Desinstalar. Por padrão seu histórico e os arquivos postos de lado ficam guardados.

## 🔒 Privacidade

- **Tudo fica no seu PC.** Não há conta, telemetria nem servidor do app.
- O que sai pela internet: a pergunta ao GitHub se há versão nova, a lista diária de vírus conhecidos (só download) e, para programas que o app não reconhece, **apenas o SHA-256** (a "impressão digital") do arquivo vai ao VirusTotal. **O arquivo em si nunca sai do PC.**
- O registro do app guarda caminhos sem o seu nome de usuário.

## Perguntas frequentes

<details>
<summary><b>Substitui o meu antivírus?</b></summary>

Ele foi feito para quem não quer um antivírus pesado: usa listas públicas de vírus conhecidos, assinatura digital e análise própria. Se você já usa outro antivírus, os dois convivem.
</details>

<details>
<summary><b>Por que ele pede administrador?</b></summary>

Para ler o disco direto (a análise de espaço leva segundos), medir o FPS pelo próprio Windows, ajustar o Windows para jogos e limpar pastas protegidas. Por isso ele mora em `C:\Program Files\CataCarniça`, onde só administrador grava.
</details>

<details>
<summary><b>O ping do app é igual ao do jogo?</b></summary>

Fica bem perto. Cada jogo é medido até onde ele joga (Valve, Amazon ou Epic em São Paulo). O número dentro do jogo pode variar alguns ms, porque o jogo soma o tempo do servidor. Jogos sem servidor público para medir (LoL, Rainbow Six, CoD…) aparecem como "sem servidor para medir".
</details>

<details>
<summary><b>Posso usar de graça?</b></summary>

Sim. O código-fonte não é público; este repositório traz só os instaladores.
</details>

## Créditos dos dados

- Listas de vírus: [abuse.ch](https://abuse.ch) — MalwareBazaar e ThreatFox (dados CC0).
- Reputação de arquivos: [VirusTotal](https://www.virustotal.com).
- Servidores para medir ping: configuração pública da Valve (Steam Datagram Relay), [Amazon GameLift ping beacons](https://docs.aws.amazon.com/gameliftservers/latest/developerguide/reference-udp-ping-beacons.html) e o [endereço de teste da Epic](https://www.epicgames.com/help/en-US/c-202300000001626/c-202300000001619/a202300000010042).

---

<div align="center"><sub>Feito no Brasil 🇧🇷 · Encontrou um problema? Abra uma <a href="https://github.com/gustadimas/catacarnica-releases/issues">issue</a> e cole o texto de <b>Mais ferramentas › Registro do app › Copiar registro</b>.</sub></div>
