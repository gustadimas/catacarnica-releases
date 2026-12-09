<div align="center">

<img src="assets/icone.png" alt="Ícone do CataCarniça: um urubu dourado com um osso no bico" width="128" height="128">

# CataCarniça

Antivírus, otimização para jogos e limpeza de disco para Windows, tudo no mesmo app e em português.

![Windows 10 e 11](https://img.shields.io/badge/Windows-10%20%7C%2011%20(64%20bits)-0078D4)
![Gratuito](https://img.shields.io/badge/pre%C3%A7o-gr%C3%A1tis-2e6b30?style=flat)

### [⬇️ Baixar o CataCarniça](https://github.com/gustadimas/catacarnica-releases/releases/latest)

Na página da versão, abra **Assets** e baixe o `CataCarnica-Setup-…exe`.

</div>

---

<!-- CAPTURAS: entram aqui os prints das telas reais (Início, Proteção, Otimizar jogos, Espaço em disco). -->

## O que ele faz

### Proteção

O antivírus é do próprio app. Ele compara cada arquivo com listas públicas de vírus conhecidos, que chegam atualizadas todo dia, confere a assinatura digital e analisa executáveis, scripts, atalhos e macros. Com o app aberto, ele também fica de olho nos downloads novos, nos programas que abrem e nas conexões com servidores de vírus conhecidos.

- Em **Programas no PC** você vê o que é cada programa instalado, se dá para confiar nele e o que abre junto com o Windows.
- Ele avisa sobre extensões do navegador instaladas à força e sobre programas indesejados.
- Arquivo suspeito vai para **Postos de lado** (a quarentena), e você pode devolver se quiser.
- Uma vez por semana ele verifica o PC sozinho, mas só quando o computador está parado e não tem jogo em tela cheia.

### Otimizar para jogos

- **Otimizar PC** confere a taxa do monitor, o plano de energia, o modo de jogo, o agendamento de GPU, se o cabo do monitor está na placa de vídeo, a velocidade da memória (XMP), a aceleração do mouse, a economia de energia da placa de rede e os programas pesados abertos. Tudo o que ele muda tem botão de desfazer.
- **Drivers:** avisa quando sai driver novo da NVIDIA, confere o driver de chipset AMD nos processadores Ryzen e mostra os drivers opcionais que o Windows Update oferece. Ele só avisa e abre o site oficial; quem instala é você.
- **Teste do mouse** mostra quantas vezes por segundo o seu mouse manda a posição (para jogo de tiro, o ideal é 1000).
- **Otimizar jogos** escolhe a placa de vídeo certa e ajusta o driver NVIDIA jogo por jogo, seja da Steam, Epic, Riot, EA, Ubisoft, Battle.net ou GOG.
- **Sua conexão para jogos** mede o ping até o servidor de cada jogo (CS2, Valorant, Fortnite, Apex, Dota 2 e outros), a oscilação e a perda, e mostra se o problema está na sua casa ou na operadora.
- **FPS antes e depois** guarda a média e o 1% low das suas partidas, assim você vê se a otimização ajudou de verdade.
- **Modo partida:** quando o jogo abre, fecha os programas pesados, deixa a energia no máximo e segura o Windows Update. Quando o jogo fecha, tudo volta como estava. Discord e chamadas continuam abertos, e cada parte pode ser desligada.
- **Pronto para jogar online** mostra se o PC tem o que o FACEIT, o Gamers Club e o Vanguard pedem (Windows 11, TPM 2.0, Secure Boot e outros) e, se faltar algo, o caminho na BIOS da marca da sua placa-mãe.

### Espaço em disco

Ele mostra o que ocupa cada disco: jogos, programas, seus arquivos, Windows e temporários. Na limpeza entram temporários, restos do Windows Update e o cache dos navegadores, dos lançadores e de programas como Discord, Spotify, Teams e Slack (com o programa fechado). Cada item explica o que é e o que acontece se você apagar. Também lista jogos e programas por tamanho e último uso, arquivos repetidos e arquivos esquecidos. Nada é apagado sem o seu clique.

### E mais

A Ficha do PC mostra a temperatura da placa de vídeo e dos discos. O app se atualiza sozinho, sempre com versões assinadas digitalmente, e o Registro do app guarda tudo o que ele fez, para você conferir.

## Antitrapaças ficam de fora

O CataCarniça nunca fecha, analisa como vírus ou altera antitrapaças (FACEIT, Gamers Club, Vanguard, Easy Anti-Cheat, BattlEye, Javelin, Ricochet e outros). Também não desliga os recursos de segurança do Windows que eles exigem e não mexe nos arquivos nem nas configurações dos seus jogos. O "Pronto para jogar online" só confere e explica: quem liga algo na BIOS é você.

## Como instalar

1. Baixe o `CataCarnica-Setup-…exe` na [última versão](https://github.com/gustadimas/catacarnica-releases/releases/latest).
2. Abra o arquivo. O Windows vai pedir permissão de administrador uma vez.
3. Clique em **Instalar**. Depois disso ele fica no ícone perto do relógio.

> **Apareceu "O Windows protegeu o computador"?** O instalador ainda não tem um certificado de assinatura de código pago, então o SmartScreen pode reclamar na primeira vez. Clique em **Mais informações** e depois em **Executar assim mesmo**. Se quiser conferir o arquivo, cada versão vem com um `.sha256` publicado junto.

Funciona no Windows 10 e no 11, 64 bits, e não precisa instalar mais nada.

## Atualizar e desinstalar

O app procura versão nova sozinho ao abrir e a cada 6 horas, e você também pode clicar em **Verificar atualizações**. Toda versão é assinada, e ele recusa qualquer uma sem assinatura válida.

Para desinstalar, vá em Configurações do Windows › Aplicativos › CataCarniça › Desinstalar. Seu histórico e os arquivos postos de lado continuam guardados, a não ser que você peça para apagar.

## Privacidade

Tudo fica no seu PC. Não tem conta, telemetria nem servidor do app.

O que passa pela internet: a consulta ao GitHub para saber se tem versão nova, o download da lista diária de vírus conhecidos e, para programas que o app não reconhece, o SHA-256 do arquivo (uma espécie de impressão digital) enviado ao VirusTotal. A medição de ping só manda pacotes de teste aos servidores dos jogos, e a busca por drivers opcionais é feita pelo próprio Windows Update. O arquivo em si nunca sai do seu PC, e o registro do app guarda os caminhos sem o seu nome de usuário.

## Perguntas frequentes

<details>
<summary><b>Substitui o meu antivírus?</b></summary>

Ele foi feito para quem não quer um antivírus pesado e usa listas públicas de vírus conhecidos, assinatura digital e análise própria. Se você já tem outro antivírus, os dois funcionam juntos.
</details>

<details>
<summary><b>Por que ele pede administrador?</b></summary>

Ele precisa disso para ler o disco direto (é por isso que a análise de espaço leva segundos), medir o FPS pelo próprio Windows, ajustar o Windows para jogos e limpar pastas protegidas. Pelo mesmo motivo ele fica em `C:\Program Files\CataCarniça`, onde só administrador consegue gravar.
</details>

<details>
<summary><b>O ping do app é igual ao do jogo?</b></summary>

Fica bem perto. O app mede até onde cada jogo roda em São Paulo (servidores da Valve, da Amazon ou da Epic). Dentro do jogo o número pode variar alguns ms, porque o jogo soma o tempo de processamento do servidor. Jogos que não têm servidor público para medir, como LoL, Rainbow Six e CoD, aparecem como "sem servidor para medir".
</details>

<details>
<summary><b>É de graça mesmo? Dá para ver o código?</b></summary>

É, e o código também é aberto, com licença MIT: dá para ler tudo o que o app faz em [gustadimas/catacarnica](https://github.com/gustadimas/catacarnica). Este repositório tem os instaladores.
</details>

## Créditos dos dados

- Listas de vírus: MalwareBazaar e ThreatFox, do [abuse.ch](https://abuse.ch) (dados CC0).
- Reputação de arquivos: [VirusTotal](https://www.virustotal.com).
- Servidores para medir o ping: configuração pública da Valve (Steam Datagram Relay), [Amazon GameLift ping beacons](https://docs.aws.amazon.com/gameliftservers/latest/developerguide/reference-udp-ping-beacons.html) e o [endereço de teste da Epic](https://www.epicgames.com/help/en-US/c-202300000001626/c-202300000001619/a202300000010042).

---

<div align="center"><sub>Feito no Brasil 🇧🇷 · Achou um problema? Abra uma <a href="https://github.com/gustadimas/catacarnica-releases/issues">issue</a> e cole o texto de <b>Mais ferramentas › Registro do app › Copiar registro</b>.</sub></div>
