# 5. Segurança de redes, identidades e sistemas operacionais

## Objetivo e escopo

Este material organiza os tópicos do item 5 do edital em grupos
semânticos, com definições, exemplos concretos, distinções entre
conceitos próximos e referências técnicas. O foco é oferecer uma base de
estudo e consulta: as definições são sintetizadas a partir de normas,
publicações técnicas e práticas consolidadas, e não substituem a leitura
das fontes primárias.

> **Nota sobre o escopo:** embora o título do item mencione "sistemas
> operacionais", os subitens fornecidos tratam expressamente de redes,
> identidades, autenticação, privilégios e acessos. Assim, o conteúdo
> abaixo segue os tópicos efetivamente apresentados, sem acrescentar uma
> seção autônoma de hardening de sistemas operacionais que não consta da
> lista.

------------------------------------------------------------------------

# 5.1. Arquitetura e segmentação de redes

## 5.1.1. Arquitetura de redes

**Definição.** Arquitetura de redes é a organização lógica e física dos
componentes, enlaces, serviços, protocolos, zonas de confiança e fluxos
de comunicação de uma rede. Ela estabelece como os dispositivos se
conectam, como os dados circulam e onde são aplicados os controles de
segurança.

A arquitetura pode ser descrita por diferentes perspectivas: -
**Topologia física:** disposição física de cabos, switches, roteadores,
pontos de acesso e demais equipamentos. - **Topologia lógica:** caminhos
e relações de comunicação, independentemente da disposição física. -
**Arquitetura em camadas:** separação de funções de comunicação em
camadas, como no modelo TCP/IP ou no modelo de referência OSI. -
**Arquitetura de segurança:** definição de zonas, fronteiras de
confiança, pontos de controle, fluxos autorizados e mecanismos de
proteção.

**Exemplo concreto.** Em uma organização, a rede pode ser estruturada em
uma zona de usuários, uma zona de servidores, uma zona de visitantes,
uma zona de gerenciamento e uma zona desmilitarizada (DMZ). O acesso da
Internet aos servidores internos não ocorre diretamente: passa por
componentes expostos na DMZ e por controles de perímetro.

**Não confundir.** - **Arquitetura de rede × topologia:** a topologia
descreve principalmente a disposição e as conexões; a arquitetura é mais
abrangente e inclui serviços, protocolos, funções, políticas e
controles. - **Arquitetura física × lógica:** dois equipamentos podem
estar fisicamente no mesmo switch, mas separados logicamente por VLANs;
inversamente, uma rede lógica pode atravessar diversos equipamentos
físicos. - **Modelo OSI × arquitetura implantada:** o OSI é um modelo de
referência conceitual; não é, por si só, um projeto físico ou uma
configuração pronta de rede.

**Referências.** ISO/IEC 7498-1 (modelo básico de referência OSI); RFC
1122 (requisitos para hosts da Internet); NIST SP 800-41 Rev. 1
(firewalls e políticas de firewall); NIST SP 800-215 (arquiteturas de
segurança de redes modernas).

## 5.1.2. Segmentação de redes

**Definição.** Segmentação de redes é a divisão de uma rede em segmentos
ou zonas menores, com o objetivo de organizar a comunicação, limitar o
alcance de incidentes, aplicar políticas diferenciadas e reduzir a
superfície de ataque. A segmentação pode ser física, lógica ou definida
por políticas de identidade e contexto.

Entre os mecanismos e abordagens mais comuns estão: - **Sub-redes IP:**
divisão lógica do espaço de endereçamento, normalmente associada a
domínios de roteamento. - **VLANs (Virtual LANs):** separação lógica de
domínios de camada 2 em uma infraestrutura comutada. - **ACLs (Access
Control Lists):** regras que permitem ou negam tráfego conforme
critérios como endereços, protocolos e portas. - **Firewalls entre
zonas:** inspeção e aplicação de políticas no tráfego que cruza
segmentos. - **Microsegmentação:** aplicação de controles granulares
entre cargas de trabalho, aplicações ou dispositivos, inclusive dentro
de um mesmo ambiente de datacenter ou nuvem.

**Exemplo concreto.** Computadores de visitantes são colocados em uma
VLAN própria, com acesso apenas à Internet. Eles não conseguem iniciar
conexões com estações administrativas, servidores internos ou interfaces
de gerenciamento. Uma política no firewall entre as zonas impõe essa
restrição.

**Não confundir.** - **Sub-rede × VLAN:** a sub-rede é uma divisão de
camada 3 (endereçamento IP); a VLAN separa domínios de broadcast na
camada 2. É comum haver correspondência de uma VLAN para uma sub-rede,
mas os conceitos não são sinônimos. - **Segmentação × isolamento:**
segmentar não significa necessariamente eliminar toda comunicação.
Segmentos podem se comunicar por rotas e controles explicitamente
autorizados. - **Segmentação × microsegmentação:** a segmentação
tradicional costuma separar redes ou zonas relativamente amplas; a
microsegmentação aplica políticas mais granulares, frequentemente entre
cargas de trabalho individuais. - **VLAN × mecanismo de segurança
completo:** VLAN organiza e separa tráfego, mas não substitui,
isoladamente, firewall, autenticação ou políticas de acesso. Erros de
configuração podem permitir comunicação indevida.

**Referências.** NIST SP 800-125B (segurança de redes de virtualização);
NIST SP 800-207 (Zero Trust Architecture); CIS Controls v8,
especialmente o controle de gerenciamento de infraestrutura de rede e o
controle de defesa de rede.

------------------------------------------------------------------------

# 5.2. Mecanismos de segurança de redes

## 5.2.1. Firewalls

**Definição.** Firewall é um componente de hardware, software ou serviço
que controla o tráfego de rede entre interfaces, hosts ou zonas, de
acordo com uma política de segurança. Em geral, aplica decisões de
permitir, negar ou, em certos casos, registrar e inspecionar
comunicações.

As principais categorias incluem: - **Firewall de filtragem de
pacotes:** decide com base em informações de cabeçalho, como IP de
origem/destino, protocolo e portas. - **Firewall stateful (com inspeção
de estado):** acompanha o estado das conexões e considera se um pacote
pertence a uma sessão previamente estabelecida. - **Firewall de camada
de aplicação / proxy firewall:** intermedeia ou inspeciona protocolos de
aplicação, podendo aplicar regras específicas ao conteúdo e ao contexto
da comunicação. - **Next-Generation Firewall (NGFW):** denominação de
mercado para firewalls que agregam recursos como inspeção profunda de
pacotes, identificação de aplicações, prevenção de intrusão e integração
com inteligência de ameaças. O conjunto exato de funções varia por
fabricante. - **Firewall de host:** executado no próprio endpoint ou
servidor e controla o tráfego de entrada e/ou saída daquele sistema.

**Exemplo concreto.** Um firewall de borda permite conexões HTTPS
destinadas ao portal público, bloqueia conexões externas diretamente
para a porta de administração dos servidores e permite que a rede de
usuários acesse o servidor DNS corporativo. Um firewall local nos
servidores restringe ainda mais quais máquinas podem se conectar a
serviços administrativos.

**Não confundir.** - **Firewall × roteador:** um roteador encaminha
pacotes entre redes; um firewall aplica uma política de segurança ao
tráfego. Um mesmo equipamento pode desempenhar ambas as funções. -
**Firewall stateless × stateful:** o primeiro avalia cada pacote segundo
regras, sem manter o contexto completo da sessão; o segundo acompanha o
estado das conexões. - **Firewall × IDS/IPS:** firewall controla
comunicações conforme regras; IDS detecta e alerta sobre atividade
suspeita; IPS pode bloquear ou interromper tráfego considerado
malicioso. Produtos podem integrar as três funções. - **Firewall ×
antivírus/EDR:** firewall controla tráfego; antivírus e EDR atuam
principalmente na detecção e resposta a ameaças no endpoint. -
**Bloquear uma porta × bloquear uma aplicação:** uma porta pode ser
usada por aplicações diferentes, e uma aplicação pode usar portas
variadas. Identificação de aplicação pode exigir inspeção mais profunda.

**Referências.** NIST SP 800-41 Rev. 1, *Guidelines on Firewalls and
Firewall Policy*; NIST SP 800-94, *Guide to Intrusion Detection and
Prevention Systems (IDPS)*.

## 5.2.2. Proxies web

**Definição.** Proxy web é um intermediário que recebe solicitações
HTTP/HTTPS de clientes e as encaminha a servidores de destino, ou recebe
respostas e as entrega aos clientes. Pode ser usado para controlar
acesso, registrar navegação, aplicar políticas, filtrar conteúdo,
armazenar cache e reduzir a exposição direta dos clientes.

Duas modalidades são especialmente importantes: - **Proxy explícito
(forward proxy):** o cliente é configurado para enviar suas solicitações
ao proxy, que atua em nome do cliente para acessar destinos externos. -
**Proxy reverso (reverse proxy):** fica à frente de servidores de origem
e recebe solicitações externas em nome deles. Pode distribuir carga,
terminar TLS, ocultar a topologia interna e aplicar controles de
segurança.

Em HTTPS, a visibilidade do conteúdo depende da configuração. Sem
descriptografia/inspeção TLS, o intermediário normalmente não tem acesso
ao conteúdo HTTP cifrado, embora possa observar metadados de conexão. A
inspeção TLS exige gestão cuidadosa de certificados, privacidade e
exceções.

**Exemplo concreto.** Uma empresa configura os navegadores para usar um
proxy explícito. O proxy bloqueia categorias de sites não autorizadas,
registra acessos e permite que apenas determinados grupos acessem
serviços externos. Em outro cenário, um proxy reverso recebe as conexões
ao portal institucional e as encaminha aos servidores internos, sem
expor diretamente esses servidores.

**Não confundir.** - **Proxy direto × proxy reverso:** o proxy direto
representa o cliente perante servidores externos; o reverso representa
os servidores perante os clientes. - **Proxy × NAT:** NAT traduz
endereços ou portas; proxy termina e estabelece comunicações em nível de
aplicação, embora certos produtos combinem as duas funções. - **Proxy ×
VPN:** VPN cria um túnel de comunicação entre pontos ou redes; proxy
intermedeia solicitações, geralmente em uma aplicação ou protocolo
específico. - **Proxy × firewall:** proxy pode aplicar controles de
segurança, mas firewall é a categoria mais ampla de controle de tráfego
entre zonas ou interfaces. Um proxy não substitui necessariamente todos
os controles de firewall.

**Referências.** RFC 9110 (HTTP Semantics); RFC 9111 (HTTP Caching);
NIST SP 800-41 Rev. 1; NIST SP 800-53 Rev. 5 (controles de proteção de
fronteira e monitoramento).

## 5.2.3. Mecanismos de controle de acesso à rede

**Definição.** Controle de acesso à rede (Network Access Control ---
NAC) é o conjunto de mecanismos que verifica se um dispositivo ou
usuário pode conectar-se à rede e sob quais condições. A decisão pode
considerar identidade, autenticação, estado de segurança do dispositivo,
tipo de conexão, localização lógica e política organizacional.

Funções comuns: - autenticar o usuário ou dispositivo antes de conceder
acesso; - verificar conformidade do endpoint, como atualização,
antivírus ou configuração exigida; - atribuir VLAN, ACL ou política
dinâmica; - colocar dispositivos não conformes em rede de quarentena ou
remediação; - registrar e acompanhar conexões.

O padrão IEEE 802.1X é frequentemente utilizado para controle de acesso
à rede baseado em portas. Em uma implantação típica, há um
**supplicant** (cliente), um **authenticator** (por exemplo, switch ou
ponto de acesso) e um **authentication server** (com frequência, um
servidor RADIUS).

**Exemplo concreto.** Ao conectar um notebook à porta de rede de um
escritório, o switch exige autenticação 802.1X. Após validar as
credenciais e a política, o sistema atribui ao notebook uma VLAN
corporativa. Um equipamento desconhecido é encaminhado para uma rede
restrita.

**Não confundir.** - **NAC × 802.1X:** NAC é uma abordagem/solução mais
ampla; 802.1X é um padrão de controle de acesso baseado em portas que
pode compor uma implantação NAC. - **Autenticação × autorização:**
autenticar é verificar quem (ou o que) está solicitando acesso;
autorizar é decidir o que essa identidade pode fazer. - **Quarentena ×
bloqueio definitivo:** a quarentena limita o acesso, mas pode permitir
serviços necessários para corrigir a não conformidade. - **Controle de
acesso à rede × firewall:** NAC decide sobre a admissão e o perfil de
acesso de usuários/dispositivos; firewall controla fluxos de tráfego.
São complementares.

**Referências.** IEEE 802.1X; RFC 3580 (uso de RADIUS com IEEE 802.1X);
NIST SP 800-53 Rev. 5, controles AC e IA.

------------------------------------------------------------------------

# 5.3. Monitoramento e proteção de redes

## 5.3.1. Monitoramento de tráfego

**Definição.** Monitoramento de tráfego é a observação, coleta e análise
de dados sobre comunicações que atravessam uma rede. Seu propósito pode
incluir diagnóstico operacional, identificação de anomalias,
investigação de incidentes, auditoria e detecção de ameaças.

Fontes e técnicas relevantes: - **Captura de pacotes (packet capture):**
coleta pacotes para análise detalhada de protocolos e comunicações. -
**NetFlow/IPFIX/sFlow:** registros ou amostras de metadados sobre
fluxos, úteis para entender quem se comunica com quem, quando, por
quanto tempo e com que volume. - **Logs de dispositivos:** eventos
registrados por firewalls, roteadores, switches, proxies, servidores DNS
e outros equipamentos. - **Espelhamento de portas (SPAN) e TAPs:**
mecanismos para disponibilizar cópias do tráfego a ferramentas de
monitoramento. - **Telemetria:** dados operacionais enviados por
equipamentos e sistemas para análise centralizada.

Um **fluxo** costuma resumir uma comunicação identificada por campos
como endereços IP, portas, protocolo e interface, mas a definição exata
depende da tecnologia.

**Exemplo concreto.** A equipe de segurança observa, por meio de
registros de fluxo, que uma estação normalmente se comunica com poucos
servidores internos e passa a enviar grande volume de dados para um
destino externo incomum. O alerta é investigado com logs de DNS,
firewall e, se necessário, captura de pacotes.

**Não confundir.** - **Monitoramento de tráfego × captura integral:**
monitorar pode envolver metadados e métricas; captura integral registra
pacotes e pode gerar grande volume de dados. - **Fluxo × pacote:** fluxo
é um resumo de uma comunicação; pacote é uma unidade individual de dados
transmitida na rede. - **Metadados × conteúdo:** metadados descrevem
características da comunicação; conteúdo corresponde aos dados
transportados. Criptografia pode ocultar o conteúdo, mas não
necessariamente todos os metadados. - **Monitoramento × prevenção:**
monitorar observa e produz informação; prevenir exige controles capazes
de impedir ou limitar a atividade.

**Referências.** RFC 7011 (IP Flow Information Export --- IPFIX); RFC
3954 (Cisco NetFlow versão 9); NIST SP 800-94.

## 5.3.2. Detecção de ameaças

**Definição.** Detecção de ameaças é o processo de identificar
atividades, comportamentos ou indicadores que possam representar
comprometimento, exploração, abuso ou violação de políticas de
segurança. Pode combinar regras, assinaturas, análise estatística,
comportamento esperado, inteligência de ameaças e correlação de eventos.

Tecnologias e conceitos associados: - **IDS (Intrusion Detection
System):** sistema que monitora eventos ou tráfego e identifica
possíveis atividades maliciosas, normalmente gerando alertas. - **IPS
(Intrusion Prevention System):** sistema que, além de detectar, pode
bloquear ou interromper atividades suspeitas em linha. - **NIDS/NIPS:**
IDS/IPS voltados à rede. - **HIDS:** IDS baseado no host, que observa
eventos locais, arquivos, processos e registros. - **SIEM:** plataforma
que centraliza, normaliza e correlaciona logs e eventos de diferentes
fontes para apoiar detecção, investigação e auditoria. - **Indicadores
de comprometimento (IoCs):** artefatos observáveis associados a possível
comprometimento, como hashes, domínios, endereços IP ou nomes de
arquivos. Um IoC isolado não prova necessariamente que houve
comprometimento. - **Detecção baseada em assinatura:** procura padrões
conhecidos. - **Detecção baseada em anomalia/comportamento:** identifica
desvios em relação a uma linha de base ou a um comportamento esperado.

**Exemplo concreto.** Um NIDS identifica uma sequência de pacotes
compatível com uma assinatura conhecida de exploração e gera um alerta.
O SIEM correlaciona esse alerta com falhas de autenticação e execução
incomum de processos no servidor, elevando a prioridade do incidente. Se
houver um IPS em linha, a comunicação pode ser bloqueada conforme a
política.

**Não confundir.** - **IDS × IPS:** IDS detecta e alerta; IPS pode atuar
preventivamente, bloqueando tráfego. Um IDS passivo não bloqueia por
definição. - **Assinatura × anomalia:** assinatura identifica padrões
previamente conhecidos; anomalia identifica desvios, inclusive
potencialmente inéditos, mas pode gerar mais falsos positivos. - **IoC ×
evidência conclusiva:** um indicador é um sinal para investigação, não
uma conclusão automática. - **SIEM × IDS:** SIEM correlaciona eventos de
várias fontes; IDS é um mecanismo de detecção em determinado domínio,
como rede ou host. Um SIEM pode receber alertas de IDS. - **Detecção ×
resposta a incidentes:** detectar é reconhecer e sinalizar; resposta
envolve triagem, contenção, erradicação, recuperação e lições
aprendidas.

**Referências.** NIST SP 800-94; NIST SP 800-61 Rev. 2 (Computer
Security Incident Handling Guide); NIST SP 800-137 (Information Security
Continuous Monitoring); MITRE ATT&CK (base de conhecimento de táticas e
técnicas adversárias).

## 5.3.3. Proteção de ambientes críticos

**Definição.** Proteção de ambientes críticos consiste na aplicação
coordenada de controles técnicos, físicos, administrativos e
operacionais para preservar a disponibilidade, integridade e
confidencialidade de sistemas cuja interrupção, alteração ou
comprometimento possa causar impactos relevantes. Inclui ambientes de
tecnologia da informação (TI) e, quando aplicável, tecnologia
operacional (TO/OT), sistemas industriais e infraestruturas críticas.

Princípios e medidas recorrentes: - **Defesa em profundidade:** uso de
múltiplas camadas de controles, de modo que a falha de uma não
comprometa automaticamente todo o ambiente. - **Segmentação e
zonas/conduítes:** separação de redes e definição de comunicações
permitidas entre zonas, especialmente em OT. - **Acesso remoto
controlado:** autenticação forte, autorização restrita, registro de
sessões e uso de pontos intermediários seguros. - **Gestão de
mudanças:** avaliação, aprovação, teste e rastreabilidade de
alterações. - **Hardening:** redução de serviços, portas, contas e
configurações desnecessárias. - **Monitoramento contínuo:** observação
de eventos, disponibilidade e comportamento. - **Resiliência e
recuperação:** redundância, backups testados, planos de continuidade e
recuperação. - **Segurança física:** controle de acesso a salas, racks,
consoles e equipamentos.

Em ambientes OT, a segurança deve considerar requisitos de segurança
física, disponibilidade, determinismo e continuidade de processos. Nem
toda prática comum em TI --- por exemplo, reinicializações frequentes ou
varreduras ativas intensivas --- é automaticamente adequada a sistemas
industriais.

**Exemplo concreto.** Em uma estação de tratamento de água, a rede de
controle industrial é separada da rede administrativa. O acesso remoto
de fornecedores ocorre por um gateway controlado, com autenticação
multifator, autorização temporária e registro da sessão. Alterações em
controladores são aprovadas e testadas, e há procedimentos manuais de
operação e recuperação.

**Não confundir.** - **TI × OT:** TI trata principalmente de
processamento e informação; OT monitora ou controla processos físicos. A
convergência entre ambas aumenta a necessidade de controles
coordenados. - **Disponibilidade × redundância:** redundância é uma
técnica que pode elevar disponibilidade, mas não garante continuidade se
houver falhas comuns, erros de configuração ou dependências
compartilhadas. - **Backup × alta disponibilidade:** backup permite
restaurar dados/serviços após perda; alta disponibilidade busca manter o
serviço operante apesar de falhas. Um não substitui o outro. - **Defesa
em profundidade × produto único:** não é sinônimo de adquirir várias
ferramentas; envolve camadas complementares de prevenção, detecção,
resposta e recuperação. - **Ambiente crítico × sistema exposto à
Internet:** criticidade decorre do impacto potencial de falha ou
comprometimento, não simplesmente da exposição externa.

**Referências.** NIST SP 800-82 Rev. 3 (Guide to Operational Technology
Security); IEC 62443 (segurança de sistemas de automação e controle
industrial); NIST Cybersecurity Framework 2.0; ISO/IEC 27001 e 27002.

------------------------------------------------------------------------

# 5.4. Segurança de identidades e autenticação

## 5.4.1. Segurança de identidades

**Definição.** Segurança de identidades é o conjunto de políticas,
processos e tecnologias usados para representar, verificar, administrar
e proteger identidades digitais de pessoas, dispositivos, aplicações e
serviços. Busca assegurar que cada entidade seja identificada de forma
confiável e tenha acesso compatível com sua função e contexto.

Conceitos fundamentais: - **Identidade digital:** representação de uma
entidade em um sistema, geralmente composta por atributos e
identificadores. - **Identificador:** atributo usado para distinguir uma
identidade, como nome de usuário, número funcional ou identificador de
dispositivo. - **Conta:** registro técnico que permite a uma identidade
interagir com um sistema. Uma identidade pode estar associada a várias
contas. - **Ciclo de vida da identidade:** criação, validação,
provisionamento, alteração, revisão, suspensão e encerramento. - **IAM
(Identity and Access Management):** disciplina e conjunto de soluções
para administrar identidades e controlar o acesso a recursos. - **IdP
(Identity Provider):** sistema que autentica usuários e fornece
declarações ou tokens de identidade a aplicações. - **Federação de
identidade:** estabelecimento de confiança entre domínios ou
organizações para que uma identidade autenticada em um domínio seja
reconhecida por outro.

**Exemplo concreto.** Quando um servidor público ingressa em uma
organização, sua identidade é validada e uma conta corporativa é criada.
A conta recebe grupos e permissões compatíveis com o cargo. Na mudança
de setor, os acessos são revistos; no desligamento, a conta é desativada
e os acessos associados são revogados.

**Não confundir.** - **Identidade × conta:** identidade representa a
entidade; conta é um registro de acesso em um sistema. Uma pessoa pode
ter várias contas, e uma conta técnica pode representar um serviço. -
**Identificação × autenticação:** identificação declara quem se é;
autenticação verifica a alegação. - **Autenticação × autorização:**
autenticação verifica identidade; autorização determina permissões. -
**IAM × diretório:** IAM é uma disciplina mais ampla; um diretório (como
LDAP/Active Directory) armazena e organiza identidades e atributos,
podendo ser um componente de IAM. - **Federação × sincronização:**
federação permite confiança e troca de afirmações entre domínios;
sincronização replica ou mantém dados de identidade em sistemas
diferentes. São mecanismos distintos.

**Referências.** NIST SP 800-63-3 (Digital Identity Guidelines, com
atualizações e partes); NIST SP 800-53 Rev. 5, família IA e controles de
acesso; ISO/IEC 24760 (framework de gerenciamento de identidade).

## 5.4.2. Segurança de credenciais

**Definição.** Credenciais são dados, objetos ou atributos apresentados
para comprovar uma identidade ou uma alegação de identidade. Segurança
de credenciais compreende sua emissão, armazenamento, uso, proteção,
renovação, revogação e recuperação.

Exemplos de credenciais: - senhas e PINs; - chaves criptográficas
privadas; - certificados digitais; - tokens físicos ou aplicativos
autenticadores; - chaves de segurança FIDO; - códigos de uso único
(OTP); - credenciais de máquina, serviço ou aplicação.

Boas práticas incluem: - armazenar senhas com funções de derivação
apropriadas para senhas, com salt individual e parâmetros de custo
adequados; não armazená-las em texto claro; - evitar reutilização e
compartilhamento de credenciais; - proteger chaves privadas e segredos
em cofres apropriados; - limitar a validade e o escopo de tokens e
credenciais; - revogar credenciais comprometidas; - evitar credenciais
padrão e segredos embutidos em código; - usar canais protegidos para
emissão e recuperação.

**Exemplo concreto.** Uma aplicação não guarda a senha do usuário em
texto claro. Guarda um verificador derivado por uma função própria para
senhas, como Argon2id, com salt único. Para uma conta privilegiada, uma
chave FIDO2 é exigida como fator adicional, reduzindo a dependência de
senha.

**Não confundir.** - **Senha × hash de senha:** a senha é o segredo
apresentado pelo usuário; o hash/verificador armazenado é resultado de
uma função de derivação. Hash rápido e sem salt não é armazenamento
adequado de senha. - **Hash × criptografia:** hash é uma transformação
unidirecional; criptografia é projetada para permitir recuperação do
texto mediante chave. - **Token × senha:** token pode ser um objeto ou
valor que representa uma autorização ou prova temporária; não é
necessariamente uma senha. - **Certificado × chave privada:**
certificado associa uma identidade a uma chave pública e é assinado por
uma autoridade; a chave privada deve permanecer sob controle do
titular. - **OTP × autenticação multifator:** OTP é um tipo de
mecanismo/credencial; MFA exige fatores de categorias diferentes, não
apenas dois códigos ou duas senhas.

**Referências.** NIST SP 800-63B (Authentication and Lifecycle
Management); NIST SP 800-132 (derivação de chaves baseada em senha); RFC
9106 (Argon2); OWASP Password Storage Cheat Sheet; FIDO Alliance,
especificações FIDO2/WebAuthn.

## 5.4.3. Mecanismos de autenticação

**Definição.** Autenticação é o processo de verificar a validade de uma
identidade alegada ou de uma entidade que solicita acesso. O processo
utiliza um ou mais autenticadores, isto é, fatores ou mecanismos sob
controle do usuário ou dispositivo.

As categorias clássicas de fatores são: 1. **Algo que se sabe:** senha,
PIN ou resposta secreta. 2. **Algo que se tem:** token físico, telefone
registrado ou chave de segurança. 3. **Algo que se é:** característica
biométrica, como impressão digital ou reconhecimento facial.

Mecanismos relevantes: - **Autenticação por senha:** verifica um segredo
memorizado. - **OTP:** código de uso único, gerado por evento (HOTP) ou
baseado em tempo (TOTP). - **Certificado digital/mTLS:** autentica um
cliente ou servidor por meio de certificado e prova de posse da chave
privada. - **Autenticação biométrica:** utiliza características físicas
ou comportamentais; em sistemas robustos, costuma ser combinada com um
dispositivo ou fator de posse. - **MFA (Multi-Factor Authentication):**
exige dois ou mais fatores de categorias distintas. - **Autenticação
resistente a phishing:** utiliza mecanismos que vinculam a autenticação
ao domínio/serviço legítimo, como passkeys/WebAuthn, dificultando a
reutilização de credenciais em sites falsos. - **SSO (Single Sign-On):**
permite que o usuário acesse múltiplas aplicações após uma autenticação
central, dentro de uma relação de confiança. - **Protocolos de
federação:** SAML 2.0 e OpenID Connect são usados para transportar
afirmações ou informações de autenticação/identidade entre provedores e
aplicações. OAuth 2.0, por sua vez, é um framework de autorização
delegada, não um protocolo de autenticação por si só.

**Exemplo concreto.** Para acessar o sistema financeiro, o usuário
informa sua conta e confirma a autenticação com uma chave de segurança
FIDO2. O navegador e o serviço verificam a resposta criptográfica
vinculada ao domínio legítimo, o que reduz a eficácia de páginas de
phishing que imitam o portal.

**Não confundir.** - **Dois passos × dois fatores:** digitar senha e
depois outro segredo conhecido pode representar duas etapas, mas não
necessariamente MFA. MFA requer fatores de categorias diferentes. -
**Biometria × segredo:** biometria não é um segredo tradicional e não
pode ser simplesmente trocada após vazamento; por isso, seu uso exige
proteção adicional e mecanismos de revogação/recuperação. - **SSO ×
MFA:** SSO trata de experiência e centralização de autenticação; MFA
trata da quantidade e diversidade de fatores. Podem ser usados juntos. -
**OAuth 2.0 × OpenID Connect:** OAuth 2.0 trata de autorização delegada;
OpenID Connect acrescenta uma camada de identidade/autenticação sobre
OAuth 2.0. - **SAML × OAuth:** SAML é um padrão de federação baseado em
afirmações XML; OAuth 2.0 é um framework de autorização; OpenID Connect
usa tokens e fluxos definidos sobre OAuth 2.0. - **Autenticação ×
assinatura digital:** autenticação verifica uma identidade ou posse de
autenticador em um contexto; assinatura digital fornece evidência
criptográfica de integridade e origem de uma mensagem/documento,
conforme o esquema e a gestão de chaves. Uma assinatura pode contribuir
para autenticação, mas os conceitos não são idênticos.

**Referências.** NIST SP 800-63B; NIST SP 800-63C (Federation and
Assertions); RFC 6749 (OAuth 2.0); OpenID Connect Core 1.0; OASIS SAML
2.0; W3C Web Authentication (WebAuthn).

------------------------------------------------------------------------

# 5.5. Gestão de privilégios e acessos

## 5.5.1. Gestão de privilégios

**Definição.** Gestão de privilégios é o processo de controlar,
conceder, monitorar, revisar e revogar permissões elevadas ou
capacidades especiais que permitem executar operações sensíveis em
sistemas, aplicações, bancos de dados e infraestrutura.

Privilégios podem incluir instalar software, alterar configurações,
administrar contas, acessar dados restritos, modificar regras de
segurança ou executar comandos com autoridade elevada.

Práticas importantes: - **Princípio do menor privilégio:** conceder
apenas as permissões necessárias para a tarefa e pelo tempo
necessário. - **Separação de funções (SoD):** dividir atividades
críticas entre pessoas ou papéis distintos, evitando concentração
incompatível de poderes. - **PAM (Privileged Access Management):**
conjunto de processos e ferramentas para controlar contas e sessões
privilegiadas, proteger segredos, aprovar acessos e registrar
atividades. - **Acesso privilegiado just-in-time (JIT):** conceder
privilégio sob demanda, por período limitado. - **Elevação de
privilégio:** obtenção de permissões superiores às inicialmente
disponíveis; pode ser legítima e autorizada ou resultado de
exploração. - **Contas administrativas separadas:** uso de contas
específicas para tarefas privilegiadas, evitando uso cotidiano de contas
com poder excessivo.

**Exemplo concreto.** Um administrador não utiliza sua conta
privilegiada para ler e-mails ou navegar na Internet. Quando precisa
atualizar um servidor, solicita acesso temporário pelo sistema PAM. A
ferramenta libera a credencial por uma janela aprovada, registra a
sessão e revoga o acesso ao final.

**Não confundir.** - **Privilégio × permissão:** permissão é uma
autorização para realizar uma ação; privilégio costuma designar uma
permissão de maior impacto ou um nível elevado de autoridade. - **PAM ×
IAM:** IAM administra identidades e acessos de forma ampla; PAM
concentra-se no controle de acessos privilegiados. - **Menor privilégio
× negação por padrão:** menor privilégio limita o conjunto de permissões
concedidas; negação por padrão estabelece que o acesso é negado salvo
autorização explícita. São princípios complementares. - **JIT × JEA:**
JIT (just-in-time) limita quando/durante quanto tempo o privilégio
existe; JEA (just enough administration) limita quais operações
administrativas podem ser executadas. Podem ser combinados. - **Conta
compartilhada × conta de serviço:** uma conta compartilhada é usada por
múltiplas pessoas, prejudicando a responsabilização; uma conta de
serviço representa uma aplicação ou processo e deve ter credenciais e
permissões próprias, com gestão adequada.

**Referências.** NIST SP 800-53 Rev. 5, especialmente AC-6 (Least
Privilege), AC-5 (Separation of Duties) e controles de auditoria; CISA,
*Implementing Phishing-Resistant MFA* e orientações de segurança de
identidade; Microsoft, documentação de Privileged Access Management/Just
Enough Administration como exemplos de implementação.

## 5.5.2. Gestão de acessos

**Definição.** Gestão de acessos é o conjunto de processos e mecanismos
que determina quais identidades podem acessar quais recursos, em que
condições e com quais operações. Abrange solicitação, aprovação,
provisionamento, revisão, monitoramento, alteração e revogação de
acessos.

Modelos de controle de acesso: - **DAC (Discretionary Access Control):**
o proprietário do recurso pode decidir quem recebe acesso, dentro das
regras do sistema. - **MAC (Mandatory Access Control):** decisões são
impostas por uma política central, frequentemente baseada em rótulos de
segurança e níveis de classificação. - **RBAC (Role-Based Access
Control):** permissões são associadas a papéis; usuários recebem papéis
conforme suas responsabilidades. - **ABAC (Attribute-Based Access
Control):** decisões consideram atributos do sujeito, recurso, ação e
contexto, avaliados por políticas. - **ReBAC (Relationship-Based Access
Control):** decisões consideram relações entre entidades, como vínculo
de propriedade, equipe ou hierarquia, quando adotado pelo sistema.

Processos essenciais: - **Provisionamento:** criação e atribuição de
contas, papéis e permissões. - **Desprovisionamento:** remoção ou
desativação de acessos quando deixam de ser necessários. -
**Recertificação/revisão de acesso:** reavaliação periódica das
permissões por responsáveis. - **Segregação de funções:** prevenção de
combinações incompatíveis de permissões. - **Auditoria:** registro e
análise de acessos e alterações. - **Acesso baseado em contexto:**
decisão que considera fatores como dispositivo, localização, risco,
horário ou estado de conformidade.

**Exemplo concreto.** Em um sistema de compras, o papel "solicitante"
pode criar pedidos, o papel "aprovador" pode aprová-los até determinado
limite e o papel "operador financeiro" pode efetuar pagamentos. A
política impede que a mesma pessoa solicite e aprove sua própria compra.
Em uma aplicação mais dinâmica, a autorização também pode considerar o
valor do pedido, a unidade organizacional e o estado do dispositivo.

**Não confundir.** - **RBAC × ABAC:** RBAC decide principalmente com
base em papéis; ABAC avalia atributos e condições contextuais. ABAC pode
expressar políticas mais dinâmicas, mas exige governança de atributos e
políticas. - **DAC × MAC:** em DAC, o proprietário pode delegar acesso;
em MAC, a política central e os rótulos prevalecem, limitando a
discricionariedade do usuário. - **Autorização × autenticação:**
autenticação verifica a identidade; autorização decide o acesso
permitido. - **Controle de acesso lógico × físico:** lógico protege
sistemas, dados e serviços digitais; físico controla entrada em
instalações e acesso a equipamentos. Ambos são necessários e podem estar
integrados. - **Conceder acesso × revisar acesso:** provisionar concede
permissões; recertificar verifica se elas continuam justificadas. A
concessão inicial não substitui revisões periódicas. - **Controle de
acesso × criptografia:** controle de acesso decide quem pode obter ou
executar algo; criptografia protege a confidencialidade/integridade dos
dados por meio de operações criptográficas. São controles
complementares.

**Referências.** NIST SP 800-162 (Guide to Attribute Based Access
Control --- ABAC); NIST SP 800-53 Rev. 5 (família AC); NISTIR 7316
(Assessment of Access Control Systems); ANSI/INCITS 359 (Role Based
Access Control).

------------------------------------------------------------------------

# Quadro de revisão: distinções que costumam ser cobradas

  -----------------------------------------------------------------------
  Conceitos                           Distinção central
  ----------------------------------- -----------------------------------
  Arquitetura × topologia             Arquitetura abrange organização,
                                      serviços, protocolos e controles;
                                      topologia descreve
                                      conexões/disposição.

  Sub-rede × VLAN                     Sub-rede é uma divisão de camada 3;
                                      VLAN separa domínios de camada 2.

  Segmentação × microsegmentação      Segmentação separa redes/zonas;
                                      microsegmentação aplica controles
                                      mais granulares entre cargas de
                                      trabalho.

  Firewall × IDS × IPS                Firewall aplica política de
                                      tráfego; IDS detecta/alerta; IPS
                                      pode detectar e bloquear.

  Proxy direto × reverso              Direto atua em nome do cliente;
                                      reverso atua em nome do servidor.

  NAC × 802.1X                        NAC é uma solução/abordagem; 802.1X
                                      é um padrão que pode ser usado pelo
                                      NAC.

  Monitoramento × prevenção           Monitoramento observa; prevenção
                                      impede ou limita a atividade.

  Pacote × fluxo                      Pacote é unidade de transmissão;
                                      fluxo é resumo de uma comunicação.

  IDS × SIEM                          IDS detecta em uma fonte/domínio;
                                      SIEM centraliza e correlaciona
                                      eventos de múltiplas fontes.

  TI × OT                             TI processa informação; OT
                                      monitora/controla processos
                                      físicos.

  Identidade × conta                  Identidade representa a entidade;
                                      conta é o registro técnico de
                                      acesso.

  Identificação × autenticação ×      Declarar quem se é; verificar a
  autorização                         alegação; decidir o que pode fazer.

  Hash × criptografia                 Hash não é projetado para reversão;
                                      criptografia permite recuperação
                                      com chave.

  Dois passos × MFA                   Duas etapas não garantem dois
                                      fatores; MFA exige categorias
                                      distintas.

  OAuth 2.0 × OpenID Connect          OAuth 2.0 é autorização delegada;
                                      OIDC acrescenta
                                      autenticação/identidade.

  IAM × PAM                           IAM administra identidades e
                                      acessos em geral; PAM trata
                                      especialmente acessos
                                      privilegiados.

  RBAC × ABAC                         RBAC usa papéis; ABAC avalia
                                      atributos e contexto.

  Backup × alta disponibilidade       Backup restaura após perda; alta
                                      disponibilidade busca manter o
                                      serviço operante.
  -----------------------------------------------------------------------

------------------------------------------------------------------------

# Referências técnicas e bibliografia essencial

As referências abaixo são fontes primárias ou guias técnicos amplamente
utilizados. Para estudo aprofundado, recomenda-se consultar a edição
vigente e eventuais erratas/atualizações.

1.  **NIST SP 800-41 Rev. 1.** *Guidelines on Firewalls and Firewall
    Policy*. National Institute of Standards and Technology, 2009.
2.  **NIST SP 800-53 Rev. 5.** *Security and Privacy Controls for
    Information Systems and Organizations*. NIST, 2020, com atualizações
    posteriores.
3.  **NIST SP 800-63-3.** *Digital Identity Guidelines*. NIST, 2017, com
    atualizações e publicações de partes relacionadas.
4.  **NIST SP 800-63B.** *Digital Identity Guidelines: Authentication
    and Lifecycle Management*. NIST.
5.  **NIST SP 800-63C.** *Digital Identity Guidelines: Federation and
    Assertions*. NIST.
6.  **NIST SP 800-82 Rev. 3.** *Guide to Operational Technology (OT)
    Security*. NIST, 2023.
7.  **NIST SP 800-94.** *Guide to Intrusion Detection and Prevention
    Systems (IDPS)*. NIST, 2007.
8.  **NIST SP 800-137.** *Information Security Continuous Monitoring
    (ISCM) for Federal Information Systems and Organizations*. NIST,
    2011.
9.  **NIST SP 800-162.** *Guide to Attribute Based Access Control (ABAC)
    Definition and Considerations*. NIST, 2014.
10. **NIST SP 800-207.** *Zero Trust Architecture*. NIST, 2020.
11. **NIST SP 800-215.** *Guide to a Secure Enterprise Network
    Landscape*. NIST, 2022.
12. **NIST SP 800-125B.** *Secure Virtual Network Configuration for
    Virtual Machine (VM) Protection*. NIST, 2016.
13. **NIST SP 800-61 Rev. 2.** *Computer Security Incident Handling
    Guide*. NIST, 2012.
14. **ISO/IEC 7498-1.** *Information technology --- Open Systems
    Interconnection --- Basic Reference Model: The Basic Model*.
15. **ISO/IEC 27001 e ISO/IEC 27002.** Sistemas de gestão de segurança
    da informação e conjunto de controles de segurança da informação.
16. **IEC 62443.** Série de normas de segurança para sistemas de
    automação e controle industrial.
17. **IEEE 802.1X.** *Port-Based Network Access Control*.
18. **RFC 3580.** *IEEE 802.1X RADIUS Usage Guidelines*.
19. **RFC 7011.** *Specification of the IP Flow Information Export
    (IPFIX) Protocol for the Exchange of Flow Information*.
20. **RFC 6749.** *The OAuth 2.0 Authorization Framework*.
21. **RFC 9110.** *HTTP Semantics*.
22. **RFC 9111.** *HTTP Caching*.
23. **RFC 9106.** *Argon2 Memory-Hard Function for Password Hashing and
    Proof-of-Work Applications*.
24. **OASIS.** *Assertions and Protocols for the OASIS Security
    Assertion Markup Language (SAML) V2.0*.
25. **OpenID Foundation.** *OpenID Connect Core 1.0*.
26. **W3C.** *Web Authentication: An API for Accessing Public Key
    Credentials (WebAuthn)*.
27. **MITRE.** *MITRE ATT&CK*, base de conhecimento de táticas e
    técnicas adversárias.
28. **CIS.** *CIS Critical Security Controls v8*, conjunto priorizado de
    salvaguardas de cibersegurança.
29. **OWASP.** *Password Storage Cheat Sheet*, recomendações práticas
    para armazenamento de senhas.

## Como priorizar o estudo

1.  Domine as distinções conceituais do quadro de revisão: são pontos
    propensos a questões de associação, definição e comparação.
2.  Para cada mecanismo, saiba identificar **objetivo**, **posição na
    arquitetura**, **tipo de decisão** (permitir, negar, detectar,
    alertar ou bloquear) e **limitações**.
3.  Relacione os conceitos: por exemplo, segmentação define zonas;
    firewall controla fluxos entre zonas; monitoramento observa os
    fluxos; IDS/IPS detectam ou bloqueiam ameaças; SIEM correlaciona
    eventos.
4.  Em identidade e acesso, memorize a sequência lógica: identidade →
    identificação → autenticação → autorização → auditoria/revisão →
    revogação.
5.  Em questões situacionais, procure o verbo central: "verificar
    identidade" aponta para autenticação; "decidir permissões", para
    autorização; "conceder temporariamente privilégio", para JIT/PAM;
    "detectar comportamento", para IDS/monitoramento; "bloquear
    tráfego", para firewall/IPS conforme o contexto.
