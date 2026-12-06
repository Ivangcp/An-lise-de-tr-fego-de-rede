# Analise-de-trafego-de-rede
Zeek e Suricata
Laboratório: subindo Zeek e Suricata com Docker
Visão geral
Neste laboratório, você sobe Zeek e Suricata com Docker Compose, processa quatro pcaps do mesmo incidente e compara o que cada ferramenta registrou. O Zeek descreve tudo o que aconteceu na rede. O Suricata também registra o tráfego, mas aponta o que casou com uma regra.
Duração: 50 a 60 minutos. Necessário: navegador e conta no GitHub. Nada é instalado no computador.
O incidente
A estação 10.10.20.15 baixa uma falsa nota fiscal, passa a falar com um servidor de C2, procura compartilhamentos na rede de servidores e envia dados para fora.
Arquivo
Horário (UTC)
O que acontece
01-entrega.pcap
13:02
Download de NotaFiscal_7841.exe em portal-nf.example
02-c2.pcap
13:05 a 13:24
20 beacons para cdn-sync.example, um por minuto
03-varredura.pcap
13:27
Tentativas na porta 445 de 50 endereços em 10.10.10.0/24
04-exfiltracao.pcap
13:35
Envio de 3 MB para 203.0.113.60, porta 443
O tráfego é sintético, de 1º de dezembro de 2026, com IPs externos e domínios reservados para documentação. O “executável” é um arquivo inerte. Três dos pcaps também trazem navegação legítima de outras estações.
Parte 1: preparar o ambiente (10 min)
1.  Acesse github.com/codespaces e crie um Codespace a partir do modelo Blank.
2.  Arraste lab-zeek-suricata-docker.zip, fornecido pelo professor, para a lista de arquivos.
3.  No terminal, extraia o material e confira as ferramentas:
unzip lab-zeek-suricata-docker.zip
cd lab-zeek-suricata-docker
docker compose version
jq --version
ls -R
Resultado esperado: as versões do Compose e do jq, e estes arquivos:
docker-compose.yml   os dois serviços
pcaps/               as quatro capturas
regras/lab.rules     três regras do Suricata
conferir.sh          compara suas saídas com o gabarito
Baixe as imagens antes de continuar:
docker compose pull
Parte 2: subir os contêineres (10 min)
Leia o Compose antes de rodar
services:
  zeek:
    image: zeek/zeek:8.0
    network_mode: none
    volumes:
      - ./pcaps:/pcaps:ro
      - ./logs/zeek:/logs
    entrypoint: ["/bin/bash", "-ec"]
    command:
      - |
        for p in /pcaps/*.pcap; do
          nome=$$(basename "$$p" .pcap)
          rm -rf "/logs/$$nome"; mkdir -p "/logs/$$nome"; cd "/logs/$$nome"
          zeek -C -r "$$p" LogAscii::use_json=T \
            policy/protocols/conn/community-id-logging \
            policy/frameworks/files/hash-all-files
          echo "zeek: $$nome pronto"
        done

  suricata:
    image: jasonish/suricata:7.0
    network_mode: none
    volumes:
      - ./pcaps:/pcaps:ro
      - ./regras:/regras:ro
      - ./logs/suricata:/logs
    entrypoint: ["/bin/bash", "-ec"]
    command:
      - |
        for p in /pcaps/*.pcap; do
          nome=$$(basename "$$p" .pcap)
          rm -rf "/logs/$$nome"; mkdir -p "/logs/$$nome"
          suricata -k none -r "$$p" -S /regras/lab.rules -l "/logs/$$nome" \
            --init-errors-fatal --set outputs.1.eve-log.community-id=true
          echo "suricata: $$nome pronto"
        done
Trecho
Para que serve
network_mode: none
A análise é offline; o contêiner não precisa de rede
:ro
Protege os pcaps e as regras contra alteração
-r
Lê um pcap em vez de uma interface de rede
-C e -k none
Ignoram checksums errados, comuns em capturas feitas no próprio host
-S
Carrega somente o arquivo de regras indicado
--init-errors-fatal
Interrompe a execução se uma regra tiver erro
LogAscii::use_json=T
Grava os logs do Zeek em JSON, para usar jq nas duas ferramentas
community-id
Dá à mesma conexão o mesmo identificador nas duas ferramentas
$$
No Compose, representa um $ literal para o shell
Processe os pcaps
docker compose up
Resultado esperado: quatro linhas pronto de cada serviço. Depois, os dois contêineres encerram com código 0. Isso é normal: eles leem os arquivos e terminam.
docker compose ps -a
ls logs/zeek/* logs/suricata/*
Cada ferramenta tem uma pasta por pcap. Rodar docker compose up de novo refaz as saídas do zero.
Parte 3: conferir os logs do Zeek (15 min)
O Zeek cria um log por assunto. conn.log lista todas as conexões; dns.log, http.log e files.log detalham o que havia dentro delas. Outros logs, como packet_filter.log e analyzer.log, podem aparecer e não são usados aqui.
1. Entrega: qual arquivo foi baixado?
jq -r '[."id.orig_h", .host, .uri] | @tsv' logs/zeek/01-entrega/http.log
jq 'select(.mime_type=="application/x-dosexec") | {mime_type, seen_bytes, sha1}' logs/zeek/01-entrega/files.log
Resultado esperado: 4 pedidos HTTP, um deles para /download/NotaFiscal_7841.exe. Em files.log, o arquivo tem 40.864 bytes e este SHA-1:
3af87d145b75a0f2bc3e58fc75140add87a3b914
O servidor declarou application/octet-stream. O Zeek olhou o conteúdo e identificou um executável do Windows.
2. C2: existe um ritmo?
jq -r 'select(.host=="cdn-sync.example") | [(.ts|todate), .method, .uri, .user_agent] | @tsv' logs/zeek/02-c2/http.log
Resultado esperado: 20 pedidos POST iguais, com cerca de 60 segundos entre eles. Pessoas não navegam assim.
Se o jq reclamar de todate, troque (.ts|todate) por (.ts|floor|todate).
3. Varredura: quem respondeu?
jq -r .conn_state logs/zeek/03-varredura/conn.log | sort | uniq -c
jq -r 'select(.conn_state=="RSTO") | ."id.resp_h"' logs/zeek/03-varredura/conn.log
conn_state
Significado
Conexões
S0
Sem resposta
30
REJ
Porta fechada
17
RSTO
Conexão aceita e encerrada pela origem
3
Os três hosts com a porta 445 aberta são 10.10.10.10, 10.10.10.11 e 10.10.10.20. São os próximos a investigar.
4. Exfiltração: quem enviou mais dados?
jq -r '[.orig_bytes // 0, ."id.orig_h", ."id.resp_h", ."id.resp_p", .service // "-"] | @tsv' logs/zeek/04-exfiltracao/conn.log | sort -rn | head -3
Resultado esperado: no topo, 3.000.000 de bytes de 10.10.20.15 para 203.0.113.60, porta 443, com service vazio. A porta é a do HTTPS, mas o Zeek não encontrou TLS ali.
Parte 4: conferir o eve.json do Suricata (10 min)
O Suricata grava tudo em um só arquivo. O campo event_type diz o que é cada linha.
1. Que tipos de evento existem?
jq -r .event_type logs/suricata/*/eve.json | sort | uniq -c
event_type
Eventos
Equivalente no Zeek
flow
89
conn.log
fileinfo
48
files.log
http
28
http.log
alert
22
Não há: vem das regras
dns
20
dns.log
stats
4
Não usado aqui
anomaly
1
weird.log ou analyzer.log, conforme o caso
O Suricata 7 grava a pergunta e a resposta DNS em eventos separados. Por isso são 20 eventos para 10 consultas. As contagens de stats e anomaly podem variar com a versão.
2. O que virou alerta?
jq -r 'select(.event_type=="alert") | .alert.signature' logs/suricata/*/eve.json | sort | uniq -c
Resultado esperado:
 20 LAB C2 SyncAgent beacon
  1 LAB Executavel baixado por HTTP
  1 LAB Varredura SMB interna
A varredura teve 50 tentativas e um só alerta, porque a regra usa threshold e avisa uma vez por minuto a partir da 20ª tentativa.
3. E a exfiltração?
jq 'select(.event_type=="flow" and .dest_port==443) | {src_ip, dest_ip, app_proto, enviados: .flow.bytes_toserver, alerted: .flow.alerted}' logs/suricata/04-exfiltracao/eve.json
Resultado esperado: 3.115.992 bytes enviados, app_proto igual a failed e alerted igual a false. O valor passa de 3.000.000 porque o Suricata soma os cabeçalhos dos pacotes.
Nenhuma regra cobria esse envio, então não houve alerta. O registro da conexão, porém, está lá. Sem alerta não significa sem incidente.
Parte 5: ir do alerta ao contexto (5 min)
Pegue o Community ID do alerta de download no Suricata e procure a mesma conexão no Zeek:
CID=$(jq -r 'select(.alert.signature_id==1000101) | .community_id' logs/suricata/01-entrega/eve.json)
echo "$CID"
ZUID=$(jq -r --arg c "$CID" 'select(.community_id==$c) | .uid' logs/zeek/01-entrega/conn.log)
grep -h "$ZUID" logs/zeek/01-entrega/*.log | jq .
Resultado esperado: o identificador 1:bnohWgLB5nLSO5Nm7H/iAmmoobE= e, em seguida, os registros do Zeek para essa conexão em conn.log, files.log e http.log.
O caminho é sempre este: o alerta do Suricata traz o community_id, ele leva ao conn.log, e o uid do Zeek leva aos demais logs.
Conferência dos resultados
./conferir.sh
O script compara suas saídas com esta tabela e termina com Tudo certo.
Pcap
Conexões (Zeek e Suricata)
HTTP
Consultas DNS no Zeek
Alertas do Suricata
01-entrega
8
4
4
1
02-c2
25
22
3
20
03-varredura
50
0
0
1
04-exfiltracao
6
2
3
0
Ao terminar, remova os contêineres com docker compose down e pare o Codespace para não gastar a cota.
Entrega do aluno
1.  A saída do conferir.sh.
2.  Uma linha do tempo do incidente com horário, origem, destino e o log que prova cada etapa.
3.  A lista de IOCs: IPs, domínios, hash e User-Agent.
4.  Resposta curta: qual etapa o Suricata não alertou e como você a encontrou?
Resposta de referência do item 4: a exfiltração. Ela aparece no conn.log do Zeek e nos eventos flow do Suricata, pelo volume enviado e pela porta 443 sem TLS.
Solução de problemas
