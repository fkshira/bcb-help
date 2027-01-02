# Segurança do Active Directory

## Material de estudo e referência consultiva --- Edital 5.6

> **Escopo:** hardening de controladores de domínio; políticas de
> segurança do Active Directory; detecção e mitigação de ataques ao
> Active Directory (AD).\
> **Enfoque:** Active Directory Domain Services (AD DS) em ambientes
> Windows Server locais ou híbridos. AD CS, AD FS e Microsoft Entra ID
> são mencionados quando suas relações com o AD DS forem relevantes, mas
> não substituem o escopo principal.

------------------------------------------------------------------------

## 1. Visão geral: por que o Active Directory é um ativo crítico

O **Active Directory Domain Services (AD DS)** é um serviço de diretório
que centraliza informações sobre identidades, computadores, grupos,
recursos e políticas de uma organização. Ele permite autenticação,
autorização, descoberta de recursos e administração centralizada.

Em um domínio Windows, o AD não é apenas uma base de usuários: é parte
do **plano de controle de identidade**. Quem controla o diretório pode,
conforme os privilégios obtidos, alterar grupos, redefinir credenciais,
modificar políticas, controlar estações e servidores e afetar a
autenticação de aplicações.

### 1.1 Componentes essenciais

  -------------------------------------------------------------------------------
  Componente        Definição          Exemplo concreto       Não confundir com
  ----------------- ------------------ ---------------------- -------------------
  **Domínio**       Unidade            `corp.exemplo.com`     **Floresta**:
                    administrativa e   contém usuários,       conjunto de um ou
                    de segurança, com  computadores e grupos  mais domínios que
                    banco de dados de  da organização.        compartilham
                    diretório,                                esquema,
                    políticas e                               configuração e
                    relações de                               catálogo global.
                    confiança                                 
                    próprias.                                 

  **Floresta**      Limite lógico mais `corp.exemplo.com` e   **Domínio**: a
                    amplo do AD DS,    `filial.exemplo.com`   floresta pode
                    composto por       pertencem à mesma      conter vários
                    domínios que       floresta.              domínios.
                    compartilham                              
                    estrutura e                               
                    confiança                                 
                    transitiva padrão.                        

  **Controlador de  Servidor que       Um Windows Server      **Servidor
  domínio (DC)**    hospeda AD DS,     promovido a DC         membro**: participa
                    mantém uma réplica autentica usuários do  do domínio, mas não
                    do diretório e     domínio.               hospeda a função AD
                    presta serviços de                        DS de controlador.
                    autenticação e                            
                    diretório.                                

  **OU              Contêiner lógico   OU `Servidores` recebe **Grupo de
  (Organizational   usado para         uma GPO específica     segurança**:
  Unit)**           organizar objetos, para servidores.       concede permissões
                    delegar                                   a membros; OU
                    administração e                           organiza objetos e
                    vincular GPOs.                            pode ser escopo de
                                                              GPO/delegação.

  **GPO (Group      Conjunto de        Uma GPO define         **ACL**: controla
  Policy Object)**  configurações de   bloqueio de tela e     permissões sobre
                    política           configura auditoria    objetos/recursos;
                    aplicáveis a       dos DCs.               GPO configura
                    usuários e                                comportamentos e
                    computadores                              também pode alterar
                    conforme o escopo                         direitos e
                    e a precedência.                          controles.

  **Catálogo Global Serviço que        Um usuário pesquisa um **DNS**: resolve
  (GC)**            permite localizar  grupo de outro domínio nomes; GC pesquisa
                    objetos na         da floresta.           informações do
                    floresta e contém                         diretório.
                    uma réplica                               
                    parcial de                                
                    atributos de todos                        
                    os objetos da                             
                    floresta, além da                         
                    réplica completa                          
                    do domínio local.                         

  **SYSVOL**        Compartilhamento   Arquivos de uma GPO e  **NTDS.dit**: banco
                    replicado entre    um script de           de dados do
                    DCs que armazena   inicialização são      diretório; SYSVOL
                    arquivos de        distribuídos pelo      contém arquivos
                    políticas e        SYSVOL.                associados às
                    scripts de logon.                         políticas e
                                                              scripts.

  **NTDS.dit**      Banco de dados     Uma cópia não          **SAM**: banco
                    principal do AD    autorizada do arquivo  local de contas de
                    DS, contendo       pode expor hashes e    uma máquina
                    objetos e          outros segredos.       Windows; NTDS.dit é
                    atributos do                              o banco do domínio.
                    diretório,                                
                    inclusive material                        
                    sensível de                               
                    autenticação.                             

  **KRBTGT**        Conta interna do   O segredo da KRBTGT é  **Conta de serviço
                    domínio usada pelo necessário para forjar comum**: KRBTGT tem
                    KDC para operações TGTs do tipo Golden    função estrutural
                    criptográficas     Ticket.                no Kerberos do
                    relacionadas aos                          domínio.
                    tickets Kerberos.                         
  -------------------------------------------------------------------------------

### 1.2 Autenticação, autorização e auditoria

-   **Autenticação** responde: *quem é você?* Exemplo: o usuário prova
    sua identidade por Kerberos.
-   **Autorização** responde: *o que você pode fazer?* Exemplo: uma ACL
    permite que o grupo `Financeiro-Leitura` leia uma pasta.
-   **Auditoria** responde: *o que aconteceu, quando, onde e por quem?*
    Exemplo: o log registra a inclusão de um usuário em um grupo
    privilegiado.

**Pegadinha:** autenticar com sucesso não significa ter autorização para
acessar qualquer recurso. Da mesma forma, uma falha de autenticação não
prova, isoladamente, um ataque: pode decorrer de senha expirada, relógio
divergente, indisponibilidade ou configuração incorreta.

### 1.3 Replicação e consistência

Os DCs replicam alterações do diretório entre si. A replicação é
necessária à disponibilidade e à consistência do serviço, mas as
permissões de replicação são altamente sensíveis.

**Exemplo:** uma conta administrativa legítima altera um atributo de
usuário em um DC; a alteração é replicada aos demais DCs.

**Risco:** se um invasor obtiver direitos de replicação indevidos,
poderá solicitar dados sensíveis do diretório sem necessariamente copiar
diretamente o arquivo `NTDS.dit`. Essa é a base da técnica **DCSync**.

**Não confundir:** - Replicação legítima: mecanismo normal entre DCs
autorizados. - DCSync: abuso de direitos de replicação por uma
identidade que não deveria exercê-los ou a partir de origem
inesperada. - Cópia de `NTDS.dit`: acesso direto ao arquivo/banco, por
exemplo por comprometimento do DC ou de backup.

------------------------------------------------------------------------

# 2. Hardening de controladores de domínio

**Hardening** é o processo sistemático de reduzir a superfície de ataque
e fortalecer a configuração de um sistema. No caso de DCs, a prioridade
é impedir que um servidor que controla identidades seja exposto a
atividades e componentes desnecessários.

A referência central é a orientação da Microsoft *Securing Domain
Controllers Against Attack*, complementada pelas boas práticas de
proteção do AD e pelo modelo de acesso privilegiado por camadas.

## 2.1 Redução da superfície de ataque do DC

### 2.1.1 Servidor dedicado e mínimo de funções

**Definição:** um DC deve executar apenas os serviços necessários à
função de controlador de domínio e componentes estritamente
justificados. Serviços, aplicações e agentes adicionais ampliam a
superfície de ataque e podem criar caminhos indiretos de
comprometimento.

**Exemplo:** não instalar navegador, pacote de escritório, servidor web
ou ferramentas de uso geral no DC. Evitar que o controlador seja também
servidor de arquivos, aplicação ou estação de trabalho administrativa.

**Por que importa:** uma vulnerabilidade em um serviço adicional pode
oferecer execução de código no servidor que mantém o diretório e os
segredos de autenticação.

**Não confundir:** - **Hardening:** redução de componentes, serviços,
permissões e exposições. - **Patch management:** aplicação de correções.
Corrigir vulnerabilidades não substitui remover componentes
desnecessários. - **Antivírus/EDR:** mecanismo de prevenção/detecção;
não compensa uma configuração excessivamente permissiva.

### 2.1.2 Server Core

**Definição:** opção de instalação do Windows Server com interface
gráfica reduzida, destinada a diminuir componentes instalados e a
superfície de ataque.

**Exemplo:** implantar um DC em Server Core e administrá-lo remotamente
a partir de uma estação administrativa segura.

**Distinção:** Server Core não é uma edição diferente do Windows Server
nem um mecanismo de isolamento de rede. É uma opção de instalação com
menos componentes gráficos.

### 2.1.3 Atualizações e ciclo de vida

**Definição:** manter sistema operacional, firmware, agentes e
componentes do DC em versões suportadas e corrigidas, com processo de
mudança controlado.

**Exemplo:** inventariar os DCs, identificar versões fora de suporte,
testar atualizações em ambiente representativo e aplicar correções
prioritárias em janela controlada.

**Ponto consultivo:** DCs devem ter gestão de mudanças e de patches
própria ou fortemente segregada. Uma plataforma central de administração
comprometida pode se tornar caminho para comprometer todos os servidores
que ela gerencia.

**Não confundir:** - Atualizar o sistema operacional não equivale a
atualizar o nível funcional do domínio/floresta. - Nível funcional
define recursos e compatibilidade do AD; versão do Windows Server define
a plataforma do DC. - Um DC atualizado ainda pode estar vulnerável por
delegações, GPOs ou credenciais mal protegidas.

### 2.1.4 Isolamento de rede e restrição de tráfego

**Definição:** limitar comunicações com DCs às origens, destinos,
protocolos e portas estritamente necessários ao funcionamento do AD e à
administração.

**Exemplo:** permitir administração remota apenas a partir de PAWs ou
jump servers autorizados; bloquear navegação e conexões gerais à
Internet; restringir RDP a grupos e origens específicos.

**Cuidados:** a filtragem precisa considerar DNS, Kerberos, LDAP/LDAPS,
SMB, RPC, replicação, catálogo global, sincronização de horário e
topologia de sites. Bloquear portas indiscriminadamente pode interromper
autenticação e replicação.

**Não confundir:** - **Firewall de host:** controla tráfego no próprio
servidor. - **Firewall de perímetro/segmentação:** controla fluxos entre
redes. - **ACL de diretório:** controla operações sobre objetos AD, não
pacotes de rede.

### 2.1.5 Serviços e protocolos desnecessários

Medidas frequentemente recomendadas:

-   Desabilitar **Print Spooler** nos DCs quando não houver necessidade
    operacional.
-   Desabilitar **SMBv1**, protocolo legado e inseguro.
-   Restringir serviços remotos e ferramentas administrativas às origens
    autorizadas.
-   Desabilitar protocolos de autenticação legados quando a
    compatibilidade permitir.
-   Evitar uso de contas privilegiadas para navegação, e-mail ou tarefas
    cotidianas.

**Exemplo:** um DC não deve aceitar conexões de impressão nem manter
SMBv1 habilitado apenas porque uma aplicação antiga não foi
inventariada.

**Pegadinha:** desabilitar um protocolo legado é medida de hardening;
não significa que o serviço AD DS deixe de depender de protocolos de
rede específicos. A mudança deve ser precedida por análise de
dependências.

## 2.2 Proteção física, virtualização e backups

### 2.2.1 Segurança física

**Definição:** restringir acesso físico a servidores, consoles, mídias e
infraestrutura que hospeda os DCs.

**Exemplo:** datacenter com controle de acesso, registro de entrada,
proteção de console e procedimento para mídias removíveis.

**Distinção:** criptografia de disco protege dados em determinados
cenários de acesso físico, mas não substitui controle de acesso físico
nem proteção do sistema em execução.

### 2.2.2 Hipervisor e plano de gerenciamento

**Definição:** proteger o hipervisor, o plano de controle da
virtualização e as ferramentas que administram VMs de DCs. Quem controla
o host ou a ferramenta de gerenciamento pode, em muitos cenários, afetar
a confidencialidade e integridade do DC.

**Exemplo:** restringir administração do cluster de virtualização a
identidades de Tier 0, usar MFA e registrar operações de snapshot,
console e exportação de discos.

**Não confundir:** a VM estar em uma VLAN protegida não a torna segura
se a plataforma de virtualização puder ser administrada por uma conta
comprometida de nível inferior.

### 2.2.3 Backups protegidos e testados

**Definição:** manter backups consistentes, protegidos contra
alteração/exclusão e acessíveis apenas a operadores autorizados, com
testes regulares de restauração.

**Exemplo:** cópias offline ou imutáveis, criptografadas, com
credenciais distintas das usadas na administração cotidiana do domínio.

**Risco:** backup de DC pode conter cópia do `NTDS.dit` e outros
segredos. Um compartilhamento de backup com permissões amplas pode ser
um caminho mais simples para roubo de credenciais do que atacar
diretamente o DC.

**Não confundir:** - **Backup:** cópia recuperável de dados/sistema. -
**Snapshot:** estado pontual de uma VM; não é, por si só, estratégia
completa de backup. - **System State Backup:** inclui componentes
necessários à recuperação do AD, mas deve ser protegido como ativo de
alta criticidade. - **Restauração autoritativa:** procedimento
específico para fazer determinados objetos restaurados prevalecerem na
replicação; não é sinônimo de restauração comum.

## 2.3 Proteção das identidades administrativas

### 2.3.1 Modelo de camadas (Tier Model)

**Definição:** modelo que separa identidades e ativos conforme o impacto
que seu comprometimento pode causar. O modelo clássico usa níveis, e a
orientação atual da Microsoft destaca o **Tier 0** como plano de
controle de identidade.

-   **Tier 0:** DCs, contas e grupos que controlam o AD, sistemas de
    identidade e ferramentas capazes de administrar esses ativos.
-   **Tier 1:** servidores e aplicações corporativas que não controlam
    diretamente a identidade de toda a organização.
-   **Tier 2:** estações de trabalho e dispositivos de usuários.

**Exemplo:** uma conta usada para administrar estações de trabalho não
deve ser usada para entrar em um DC. Um malware na estação poderia
capturar credenciais privilegiadas se elas fossem utilizadas ali.

**Pegadinha:** classificar um ativo apenas pelo nome ou pela função
aparente é insuficiente. Um servidor de backup, EDR, hipervisor ou
sistema de gestão pode ser equivalente a Tier 0 se tiver capacidade de
controlar DCs ou credenciais privilegiadas.

### 2.3.2 PAW e estação administrativa segura

**Definição:** uma **Privileged Access Workstation (PAW)** é uma estação
dedicada e endurecida para tarefas administrativas sensíveis. Deve ter
superfície de ataque reduzida e não ser usada para navegação ou
produtividade cotidiana.

**Exemplo:** o administrador conecta-se à PAW com MFA e, a partir dela,
administra os DCs; não utiliza seu notebook de uso geral para essa
finalidade.

**Não confundir:** - **PAW:** endpoint seguro do administrador. - **Jump
server/bastion:** intermediário controlado para acesso a sistemas; pode
integrar a arquitetura, mas não é automaticamente uma PAW. - **VPN:**
canal de acesso remoto; não garante que o dispositivo de origem seja
confiável.

### 2.3.3 Contas privilegiadas separadas

**Definição:** separar a conta de uso cotidiano da conta administrativa,
limitar o número de contas privilegiadas e conceder privilégios somente
quando necessários.

**Exemplo:** `joao.silva` é usado para e-mail e tarefas comuns;
`adm-joao.silva` é utilizado apenas para administração de Tier 0, a
partir da PAW.

**Não confundir:** - **Conta separada:** reduz exposição da credencial
administrativa. - **MFA:** adiciona fator de autenticação; não elimina a
necessidade de separar contas. - **PIM/JIT:** concede privilégios
temporariamente ou sob ativação; não é simplesmente uma conta
administrativa distinta.

### 2.3.4 Privilégio mínimo e delegação granular

**Definição:** cada identidade recebe apenas os direitos e permissões
indispensáveis à sua atividade. Delegar tarefas específicas é preferível
a incluir operadores em grupos amplos como Domain Admins.

**Exemplo:** equipe de suporte pode redefinir senhas de usuários de uma
OU, sem poder alterar membros de Domain Admins ou modificar GPOs de
controladores.

**Não confundir:** - **Direito de usuário** (user right): autorização do
sistema operacional, como fazer logon localmente. - **Permissão/ACE em
objeto AD:** autorização para ler, alterar, excluir ou executar uma
operação estendida em um objeto do diretório. - **Membro de grupo:**
recebe permissões decorrentes do grupo, mas também pode haver permissões
delegadas diretamente ao objeto/conta.

### 2.3.5 Grupos privilegiados e contas de serviço

Revisar continuamente: - Domain Admins, Enterprise Admins e
Administrators; - Administrators locais e grupos com direitos
equivalentes nos DCs; - operadores de backup, operadores de servidor e
grupos delegados; - contas de serviço com SPNs e privilégios
excessivos; - contas inativas, órfãs, compartilhadas ou sem responsável.

**Exemplo:** uma conta de serviço de aplicação não precisa ser Domain
Admin para consultar uma base de dados. Deve receber apenas as
permissões e os direitos necessários.

**Pegadinha:** não é apenas a associação aos grupos privilegiados
conhecidos que importa. ACLs perigosas, direitos de replicação e
delegações sobre OUs/GPOs também podem produzir controle equivalente.

## 2.4 Proteção de credenciais e sessões

### 2.4.1 Credential Guard e proteção de LSASS

**Definição:** tecnologias e configurações do Windows podem dificultar a
extração de credenciais de memória e o abuso de processos de
autenticação. Credential Guard usa virtualização baseada em segurança
para isolar determinados segredos; a proteção de LSASS dificulta acesso
não autorizado ao processo.

**Exemplo:** habilitar os controles compatíveis nos endpoints
administrativos e servidores elegíveis, validando compatibilidade e
telemetria.

**Não confundir:** esses mecanismos reduzem determinados caminhos de
roubo de credenciais, mas não impedem todas as formas de comprometimento
de conta, abuso de tickets, DCSync ou exploração do próprio AD.

### 2.4.2 Protected Users e Authentication Policies/Silos

**Definição:** recursos do AD que podem impor restrições adicionais a
contas sensíveis, reduzindo exposição a mecanismos de autenticação
legados ou restringindo onde e como contas privilegiadas podem
autenticar.

**Exemplo:** avaliar a inclusão de contas administrativas elegíveis no
grupo Protected Users e restringir autenticação de uma conta de Tier 0 a
hosts autorizados por meio de políticas/silos, após testes.

**Pegadinha:** Protected Users não é uma solução universal nem deve ser
aplicada sem análise de compatibilidade. Contas de serviço, aplicações
legadas e fluxos que dependam de protocolos incompatíveis podem ser
afetados.

## 2.5 Baselines e configuração verificável

**Definição:** baseline é um conjunto documentado de configurações
mínimas aprovadas para determinado tipo de ativo. Em DCs, pode ser
aplicado por GPO e validado continuamente.

**Exemplo:** baseline define firewall ativo, auditoria avançada,
restrições de logon, SMBv1 desabilitado, serviços mínimos e
configurações de autenticação.

**Referências úteis:** Microsoft Security Compliance Toolkit e
recomendações de segurança do Windows Server; CIS Microsoft Windows
Server Benchmark como referência complementar de configuração.

**Não confundir:** baseline é uma referência de configuração; GPO é um
mecanismo de distribuição/aplicação; compliance é a avaliação de
aderência à baseline.

------------------------------------------------------------------------

# 3. Políticas de segurança do Active Directory

As políticas do AD são implementadas por uma combinação de GPOs,
permissões sobre objetos, políticas de autenticação, configurações de
protocolo e processos administrativos. Não existe uma única "política de
segurança do AD" que resolva todos os riscos.

## 3.1 Group Policy: escopo, herança e precedência

### 3.1.1 Como uma GPO é aplicada

Uma GPO pode conter configurações de computador e de usuário. Seu escopo
depende do vínculo a sites, domínios ou OUs, além de filtros de
segurança e filtros WMI.

A ordem clássica de processamento é **LSDOU**: 1. **Local** --- política
local da máquina; 2. **Site** --- política vinculada ao site do AD; 3.
**Domain** --- política vinculada ao domínio; 4. **OU** --- política
vinculada à OU, da mais alta para a mais específica na hierarquia.

Em regra, configurações posteriores podem prevalecer sobre as
anteriores, mas há exceções e controles como *Enforced* e *Block
Inheritance*.

**Exemplo:** uma GPO de domínio define bloqueio de tela em 15 minutos;
uma GPO vinculada a uma OU mais específica define 10 minutos. A
configuração efetiva depende da precedência e de eventuais opções de
herança/forçamento.

**Não confundir:** - **Vínculo (link):** associa uma GPO a site, domínio
ou OU. - **Filtro de segurança:** define quais usuários/computadores têm
permissão para aplicar a GPO. - **Filtro WMI:** restringe a aplicação
conforme características do computador. - **Block Inheritance:** impede
herança de GPOs não forçadas. - **Enforced:** impede que níveis
inferiores bloqueiem a herança daquela GPO e altera a precedência
conforme as regras do Group Policy.

### 3.1.2 GPOs de DCs

**Definição:** políticas vinculadas à OU **Domain Controllers** ou a uma
estrutura equivalente devem estabelecer configurações específicas para
os controladores.

**Exemplo:** uma GPO dedicada restringe logon interativo, configura
auditoria avançada, firewall e direitos de usuário nos DCs.

**Cuidado:** alterações em GPOs de domínio ou DCs podem afetar todos os
controladores. Mudanças devem ser testadas, documentadas, aprovadas e
monitoradas.

## 3.2 Políticas de senha e bloqueio

### 3.2.1 Password Policy

**Definição:** política que estabelece requisitos como comprimento
mínimo, histórico, idade mínima/máxima e complexidade de senha. Em
domínio tradicional, a política de senha de domínio é normalmente
definida na GPO vinculada à raiz do domínio.

**Exemplo:** a organização exige senhas longas, bloqueia senhas
conhecidas como comprometidas por controles complementares e evita
reutilização de senhas anteriores.

**Ponto de atenção:** comprimento, resistência a senhas
comuns/comprometidas, MFA e monitoramento são mais relevantes do que
depender apenas de regras de composição artificiais.

### 3.2.2 Fine-Grained Password Policies (FGPP)

**Definição:** políticas de senha refinadas permitem aplicar
configurações diferentes a usuários ou grupos de segurança específicos,
por meio de Password Settings Objects (PSOs), sem depender
exclusivamente da política única do domínio.

**Exemplo:** contas administrativas recebem requisitos mais rigorosos e
parâmetros de bloqueio distintos dos usuários comuns, desde que a
arquitetura e a compatibilidade sejam avaliadas.

**Não confundir:** FGPP não é uma GPO comum vinculada a uma OU. PSOs são
aplicados a usuários/grupos e têm regras próprias de precedência.

### 3.2.3 Account Lockout Policy

**Definição:** estabelece limiar de tentativas inválidas, duração do
bloqueio e janela de observação.

**Exemplo:** após determinado número de tentativas malsucedidas dentro
de uma janela, a conta é bloqueada temporariamente.

**Trade-off:** limiar muito baixo facilita negação de serviço por
bloqueio intencional de contas; limiar muito alto reduz a proteção
contra tentativa repetida de senha. O desenho deve considerar MFA,
detecção de password spraying e comportamento dos usuários.

**Não confundir:** - **Account lockout:** bloqueio da conta após
falhas. - **Desabilitar conta:** estado administrativo que impede seu
uso até reativação. - **Senha expirada:** exige troca conforme política,
mas não equivale a bloqueio. - **Smart lockout:** recurso associado a
serviços de identidade em nuvem, não sinônimo automático do mecanismo
clássico de bloqueio do AD DS.

## 3.3 Políticas de autenticação e protocolos

### 3.3.1 Kerberos

**Definição:** protocolo de autenticação baseado em tickets. No AD, o
KDC, executado nos DCs, emite tickets que permitem ao usuário
autenticar-se e acessar serviços sem transmitir a senha a cada acesso.

Fluxo simplificado: 1. O cliente solicita um **TGT** ao serviço de
autenticação (AS). 2. O KDC valida a solicitação e emite o TGT. 3. O
cliente apresenta o TGT para solicitar um **TGS/service ticket** para
determinado serviço. 4. O cliente apresenta o ticket de serviço ao
servidor de destino.

**Exemplo:** o usuário autentica-se no domínio e acessa um
compartilhamento de arquivos usando Kerberos, sem digitar novamente a
senha.

**Não confundir:** - **TGT:** ticket que permite solicitar tickets de
serviço. - **TGS/service ticket:** ticket destinado a um serviço
específico. - **SPN:** identificador de uma instância de serviço
associado a uma conta; não é o ticket. - **KDC:** serviço que
emite/gerencia tickets; no AD DS funciona nos DCs.

### 3.3.2 NTLM

**Definição:** família de protocolos de autenticação Windows anterior ao
Kerberos, ainda encontrada por compatibilidade em determinados cenários.
Deve ser inventariada e reduzida quando possível.

**Exemplo:** uma aplicação legada ou acesso por endereço IP pode
provocar uso de NTLM em vez de Kerberos.

**Não confundir:** NTLM não é sinônimo de LDAP nem de Kerberos.
Restringir NTLM exige identificar dependências; desabilitá-lo
abruptamente pode interromper aplicações.

### 3.3.3 LDAP, LDAPS, assinatura e channel binding

-   **LDAP:** protocolo de acesso e consulta ao diretório.
-   **LDAPS:** LDAP protegido por TLS, tradicionalmente associado à
    porta 636.
-   **LDAP signing:** fornece proteção de integridade/autenticidade da
    comunicação LDAP conforme o mecanismo de assinatura.
-   **LDAP channel binding:** vincula a autenticação da camada de
    aplicação ao canal TLS, ajudando a dificultar determinados ataques
    de retransmissão.

**Exemplo:** exigir assinatura LDAP e channel binding compatível em
clientes e servidores reduz o risco de ataques que adulterem ou
retransmitam sessões LDAP.

**Não confundir:** criptografia TLS protege a confidencialidade do
canal; assinatura e channel binding tratam propriedades adicionais de
integridade/autenticação. LDAPS não corrige permissões excessivas no
diretório.

### 3.3.4 SMB signing e SMBv1

**Definição:** SMB é protocolo de compartilhamento de arquivos e
comunicação Windows. A assinatura SMB ajuda a proteger a
integridade/autenticidade das mensagens; SMBv1 é uma versão antiga que
deve ser desativada quando não houver dependência legítima.

**Exemplo:** exigir assinatura SMB em fluxos compatíveis e remover SMBv1
dos DCs.

**Não confundir:** assinatura SMB não equivale à criptografia SMB.
Assinatura protege integridade; criptografia protege confidencialidade e
integridade do tráfego conforme a implementação.

### 3.3.5 Pré-autenticação Kerberos

**Definição:** mecanismo que exige prova prévia de conhecimento do
segredo da conta antes de o KDC emitir a resposta AS-REP normal.
Desabilitá-la em uma conta pode permitir AS-REP Roasting.

**Exemplo:** uma conta antiga está configurada com
`Do not require Kerberos preauthentication`; um invasor pode obter
material de resposta e tentar quebrá-lo offline.

**Pegadinha:** AS-REP Roasting não é Kerberoasting. O primeiro explora
ausência de pré-autenticação; o segundo obtém tickets TGS associados a
SPNs para tentativa de quebra offline.

## 3.4 Delegação Kerberos

### 3.4.1 Delegação irrestrita

**Definição:** permite que um serviço receba credenciais delegáveis de
usuários e as utilize em nome deles para acessar outros serviços. É
especialmente perigosa quando concedida a servidores ou contas
comprometíveis.

**Exemplo:** um servidor web comprometido com delegação irrestrita pode
expor tickets de usuários que se autenticaram nele.

**Não confundir:** delegação Kerberos é um recurso legítimo de SSO; o
risco decorre do escopo e da configuração. Não é o mesmo que delegar
administração de uma OU.

### 3.4.2 Delegação restrita e baseada em recursos (RBCD)

-   **Delegação restrita (constrained delegation):** limita os serviços
    de destino aos quais uma identidade pode delegar.
-   **Resource-Based Constrained Delegation (RBCD):** a autorização para
    delegar é definida no objeto do recurso de destino, indicando quais
    identidades podem atuar em nome de usuários para aquele recurso.

**Exemplo:** uma aplicação pode delegar autenticação apenas para um
serviço backend específico, em vez de receber delegação irrestrita.

**Pegadinha:** "restrita" não significa "inofensiva". ACLs que permitam
alterar a configuração RBCD podem ser exploradas para obter acesso
indevido.

## 3.5 ACLs, grupos e delegação administrativa

**Definição:** o AD usa listas de controle de acesso (ACLs) em objetos.
Cada entrada (ACE) concede ou nega direitos a um usuário ou grupo.
Permissões podem ser herdadas ou explícitas.

Permissões sensíveis incluem: - `GenericAll`: controle amplo sobre o
objeto; - `GenericWrite`: capacidade ampla de modificar atributos; -
`WriteDACL`: alterar a lista de controle de acesso; - `WriteOwner`:
alterar proprietário do objeto; - `AllExtendedRights`: conjunto de
direitos estendidos; - direitos de replicação, como
`Replicating Directory Changes` e `Replicating Directory Changes All`.

**Exemplo:** um grupo de suporte recebe `Reset Password` em uma OU de
usuários, mas não `WriteDACL` sobre a raiz do domínio.

**Não confundir:** permissão de redefinir senha não é o mesmo que
permissão de alterar a ACL; `GenericAll` sobre um objeto não equivale
automaticamente a ser Domain Admin, embora possa permitir escalada
dependendo do objeto e das relações.

## 3.6 Proteção de contas de serviço

### 3.6.1 SPN e contas de serviço

**Definição:** o SPN identifica um serviço para autenticação Kerberos.
Ele é associado a uma conta que representa a identidade sob a qual o
serviço executa.

**Exemplo:** `HTTP/app.corp.exemplo.com` é um SPN associado à conta que
executa a aplicação web.

**Não confundir:** SPN é um nome lógico de serviço, não uma senha, uma
conta nem um protocolo.

### 3.6.2 gMSA

**Definição:** Group Managed Service Account é uma conta de serviço cuja
senha é gerenciada pelo domínio e rotacionada automaticamente, reduzindo
a necessidade de senhas estáticas conhecidas por operadores.

**Exemplo:** serviço Windows usa uma gMSA autorizada a executar apenas
naquele conjunto de servidores.

**Não confundir:** gMSA reduz o risco de gestão manual de senha, mas não
elimina a necessidade de limitar privilégios, hosts autorizados, SPNs e
permissões.

------------------------------------------------------------------------

# 4. Detecção de ataques ao Active Directory

Detecção eficaz combina telemetria dos DCs, endpoints administrativos,
servidores, DNS, ferramentas de gestão, backups e tráfego de rede. Um
único evento raramente confirma um ataque: a análise deve considerar
contexto, identidade, origem, horário, volume, sequência e desvio da
linha de base.

## 4.1 Fontes de telemetria

  ----------------------------------------------------------------------------------
  Fonte                      O que revela       Exemplo de uso    Limitação
  -------------------------- ------------------ ----------------- ------------------
  **Security Event Log dos   Logons, alterações Alertar para      Eventos dependem
  DCs**                      de contas/grupos,  inclusão de       da política de
                             uso de             usuário em Domain auditoria e
                             privilégios,       Admins.           retenção.
                             acesso a objetos e                   
                             eventos Kerberos.                    

  **Directory Service log**  Eventos            Investigar        Não substitui o
                             relacionados ao    problemas de      Security Log.
                             serviço de         replicação e      
                             diretório e sua    integridade.      
                             operação.                            

  **Sysmon/EDR**             Processos,         Detectar          Precisa ser
                             conexões,          ferramentas       configurado e
                             alterações e       suspeitas ou      correlacionado;
                             comportamentos no  acesso anômalo a  não é telemetria
                             endpoint.          LSASS.            completa do
                                                                  protocolo AD.

  **DNS**                    Consultas e        Identificar       Consultas DNS
                             padrões de         descoberta de     isoladas raramente
                             resolução.         DCs, nomes        comprovam
                                                suspeitos e       comprometimento.
                                                infraestrutura de 
                                                comando e         
                                                controle.         

  **Netflow/firewall/NDR**   Fluxos e           Identificar       Pode não revelar
                             origens/destinos   estação comum     conteúdo de
                             de comunicação.    realizando        tráfego
                                                operações típicas criptografado.
                                                de replicação.    

  **SIEM**                   Correlação e       Relacionar        A qualidade
                             retenção           alteração de      depende de fontes,
                             centralizada de    grupo, logon      regras e
                             eventos.           remoto e acesso a sincronização de
                                                DC.               horário.

  **Ferramentas de avaliação Configurações      Mapear ACLs       Encontrar uma
  AD**                       frágeis, relações  perigosas e       exposição não
                             de privilégio e    delegações.       significa que ela
                             caminhos de                          foi explorada.
                             ataque.                              
  ----------------------------------------------------------------------------------

## 4.2 Auditoria avançada e eventos importantes

A auditoria deve ser planejada antes do incidente. Habilitar categorias
sem dimensionar volume, retenção e encaminhamento pode produzir logs
insuficientes ou excessivos.

### 4.2.1 Eventos de logon e autenticação

  ----------------------------------------------------------------------------
  Evento            Significado geral  Exemplo de            Cuidado
                                       alerta/investigação   interpretativo
  ----------------- ------------------ --------------------- -----------------
  **4624**          Logon              Logon administrativo  É necessário
                    bem-sucedido.      em DC a partir de     interpretar o
                                       estação não           tipo de logon e a
                                       autorizada.           origem.

  **4625**          Falha de logon.    Muitas falhas         Falhas também
                                       distribuídas entre    ocorrem por senha
                                       contas podem indicar  errada, serviço
                                       password spraying.    desconfigurado ou
                                                             tarefa agendada.

  **4648**          Tentativa de logon Processo ou usuário   Pode ser legítimo
                    usando credenciais fornecendo            em administração
                    explícitas.        credenciais           delegada.
                                       diferentes das da     
                                       sessão.               

  **4672**          Privilégios        Sessão com            Administradores
                    especiais          privilégios           legítimos também
                    atribuídos a novo  administrativos em    geram o evento.
                    logon.             horário incomum.      

  **4768**          Solicitação de TGT Padrão incomum de     Volume e códigos
                    Kerberos.          solicitações ou       de resultado
                                       falhas para uma       precisam de
                                       conta.                baseline.

  **4769**          Solicitação de     Pico de tickets para  Aplicações e
                    ticket de serviço  muitos SPNs pode      usuários
                    Kerberos (TGS).    sugerir               legítimos também
                                       Kerberoasting.        solicitam vários
                                                             TGS.

  **4771**          Falha de           Volume anormal pode   Não é,
                    pré-autenticação   indicar tentativa de  isoladamente,
                    Kerberos.          senha ou problema de  prova de AS-REP
                                       autenticação.         Roasting.

  **4776**          Validação de       Aumento inesperado de Deve ser
                    credenciais NTLM.  autenticações NTLM.   analisado com
                                                             origem, conta e
                                                             aplicação.
  ----------------------------------------------------------------------------

### 4.2.2 Eventos de alteração de contas, grupos e diretório

  ------------------------------------------------------------------------
  Evento            Significado geral  Exemplo de uso    Cuidado
  ----------------- ------------------ ----------------- -----------------
  **4720**          Conta de usuário   Conta             Criação pode ser
                    criada.            privilegiada nova legítima;
                                       fora de processo  conferir
                                       aprovado.         solicitante e OU.

  **4722**          Conta habilitada.  Reativação de     Correlacionar com
                                       conta antiga ou   mudança aprovada.
                                       privilegiada.     

  **4724**          Tentativa de       Redefinição de    Não significa
                    redefinir senha de conta sensível    necessariamente
                    conta.             por operador      que a redefinição
                                       inesperado.       foi bem-sucedida;
                                                         verificar o
                                                         resultado e
                                                         eventos
                                                         correlatos.

  **4728 / 4732 /   Membro adicionado  Inclusão em       O tipo de grupo
  4756**            a grupo global /   Domain Admins ou  importa;
                    local de domínio / grupo             verificar o
                    universal,         equivalente.      SID/nome do grupo
                    respectivamente.                     e o membro.

  **4729 / 4733 /   Membro removido de Remoção de conta  Mudanças podem
  4757**            grupo global /     de grupo          ser parte de
                    local de domínio / privilegiado.     resposta
                    universal.                           legítima.

  **4738**          Conta de usuário   Alteração         Examinar quais
                    alterada.          inesperada de     atributos mudaram
                                       atributos         e quem realizou a
                                       sensíveis.        alteração.

  **4740**          Conta bloqueada.   Bloqueios         Pode indicar
                                       simultâneos em    password
                                       várias contas.    spraying, mas
                                                         também erro de
                                                         serviço.

  **5136**          Objeto do          Alteração de      Exige habilitar
                    diretório          atributo, ACL ou  auditoria de
                    modificado.        configuração      alterações de
                                       relevante.        serviço de
                                                         diretório e SACL
                                                         apropriada.

  **4662**          Operação realizada Investigar uso de Depende de SACL e
                    sobre um objeto.   direitos de       auditoria de
                                       replicação.       acesso a objetos;
                                                         volume pode ser
                                                         elevado.

  **1102**          Log de auditoria   Limpeza de log em Pode haver
                    de segurança       DC.               manutenção
                    apagado.                             autorizada;
                                                         tratar como
                                                         evento de alta
                                                         relevância.
  ------------------------------------------------------------------------

**Nota:** os números e descrições de eventos podem variar conforme a
versão do Windows e a configuração. Consulte a documentação Microsoft do
evento e valide os campos disponíveis no ambiente.

### 4.2.3 DCSync e auditoria de replicação

**O que detectar:** operações de replicação executadas por contas que
não sejam DCs autorizados ou identidades administrativas explicitamente
aprovadas.

**Pistas:** - eventos 4662 com direitos de replicação relevantes, quando
a auditoria de acesso a objetos e SACL estão configuradas; - origem de
rede que não corresponde a DC autorizado; - conta que não deveria
possuir `Replicating Directory Changes` ou direitos correlatos; -
correlação com logons privilegiados ou alterações recentes de ACL.

**Exemplo:** uma estação de trabalho comum realiza operações de
replicação usando uma conta de serviço. A equipe verifica permissões na
raiz do domínio, origem da conexão e eventos de autenticação.

**Não confundir:** replicação entre DCs é esperada. A detecção deve
identificar uso anômalo dos direitos, não gerar alerta indiscriminado
para toda replicação.

## 4.3 Principais técnicas de ataque e sinais de detecção

### 4.3.1 Reconhecimento e enumeração

**Definição:** coleta de informações sobre usuários, grupos,
computadores, OUs, GPOs, SPNs, trusts e permissões do AD. Parte dessas
consultas é permitida a usuários autenticados por padrão, portanto a
enumeração pode ocorrer sem exploração de vulnerabilidade.

**Exemplo:** uma conta recém-comprometida passa a consultar grande
quantidade de objetos, grupos privilegiados e relações de confiança em
curto intervalo.

**Sinais:** volume e diversidade anormais de consultas LDAP, execução de
ferramentas de mapeamento, consultas de grupos privilegiados e
correlação com atividade suspeita no endpoint.

**Não confundir:** consulta LDAP legítima não é, por si, ataque. O
indicador é o contexto, a escala, a origem e o encadeamento com outras
ações.

### 4.3.2 Password spraying e brute force

-   **Brute force:** muitas tentativas de senha contra uma conta ou
    conjunto pequeno de contas.
-   **Password spraying:** poucas senhas comuns testadas contra muitas
    contas, buscando evitar bloqueios por conta.

**Exemplo:** várias contas apresentam uma falha de autenticação
semelhante, originada de uma mesma estação, seguida de um logon
bem-sucedido em uma delas.

**Detecção:** eventos 4625, 4771 e 4776; distribuição temporal;
quantidade de contas por origem; sucesso após falhas; padrões de
autenticação.

**Pegadinha:** password spraying não é credential stuffing. Credential
stuffing usa pares usuário/senha previamente comprometidos, normalmente
reutilizados em outros serviços.

### 4.3.3 Kerberoasting

**Definição:** técnica que solicita tickets TGS de serviços associados a
SPNs e tenta quebrar offline o material criptográfico relacionado à
senha da conta de serviço.

**Exemplo:** uma conta comum solicita, em curto período, tickets para
muitos SPNs incomuns; posteriormente, a senha fraca de uma conta de
serviço é descoberta.

**Detecção:** - volume ou diversidade anormal de eventos 4769; -
solicitações de TGS para muitos SPNs por usuário que normalmente não os
acessa; - uso de tipos de criptografia legados ou inesperados,
interpretado no contexto; - contas de serviço com SPNs e senhas
fracas/antigas.

**Mitigação:** gMSA quando compatível, senhas longas e aleatórias para
contas não gerenciadas, privilégio mínimo, inventário de SPNs e revisão
periódica.

**Não confundir:** o invasor não precisa ser administrador para
solicitar TGS em muitos cenários. O alvo é a senha da conta de serviço,
não necessariamente a senha do usuário que fez a solicitação.

### 4.3.4 AS-REP Roasting

**Definição:** abuso de contas configuradas para não exigir
pré-autenticação Kerberos. O atacante obtém material AS-REP que pode ser
submetido a tentativa de quebra offline.

**Exemplo:** uma conta de serviço antiga está com pré-autenticação
desabilitada e senha fraca.

**Detecção:** inventariar contas com a opção de não exigir
pré-autenticação; monitorar solicitações AS-REP incomuns e eventos
Kerberos correlatos.

**Mitigação:** habilitar pré-autenticação, salvo exceção tecnicamente
justificada; fortalecer senha e remover contas obsoletas.

**Não confundir:** Kerberoasting explora tickets TGS associados a SPNs;
AS-REP Roasting explora a ausência de pré-autenticação no fluxo AS.

### 4.3.5 Pass-the-Hash (PtH)

**Definição:** uso de material NTLM derivado da senha (hash) para
autenticar, sem precisar conhecer a senha em texto claro, em
cenários/protocolos que aceitem esse mecanismo.

**Exemplo:** após obter um hash de uma estação comprometida, o atacante
tenta autenticar-se em outro sistema que aceita NTLM.

**Detecção:** logons NTLM incomuns, autenticações laterais entre
estações, uso de contas administrativas em endpoints comuns e telemetria
EDR.

**Mitigação:** reduzir NTLM, proteger LSASS, Credential Guard quando
aplicável, contas administrativas separadas, restrições de logon e
segmentação.

**Não confundir:** - PtH usa hash/material NTLM. - Pass-the-Ticket usa
ticket Kerberos roubado. - Credential stuffing usa pares de credenciais
(usuário/senha) obtidos de vazamentos.

### 4.3.6 Pass-the-Ticket (PtT)

**Definição:** reutilização de ticket Kerberos roubado, como TGT ou TGS,
para autenticar-se sem conhecer a senha da conta.

**Exemplo:** um invasor extrai um ticket de uma sessão administrativa e
o reutiliza para acessar um servidor autorizado àquela identidade.

**Detecção:** tickets utilizados em hosts/origens incompatíveis com o
padrão da identidade, sessões simultâneas anômalas e telemetria de
acesso a credenciais/tickets.

**Mitigação:** proteger endpoints e LSASS, limitar logon privilegiado,
reduzir tempo de exposição de credenciais, usar PAWs e responder à
sessão comprometida.

**Não confundir:** PtT não é a mesma coisa que forjar um ticket. No PtT
o ticket é roubado; no Golden/Silver Ticket ele é construído/forjado com
segredo criptográfico.

### 4.3.7 Golden Ticket

**Definição:** ticket TGT Kerberos forjado com o segredo da conta
KRBTGT, permitindo ao atacante criar tickets que representam identidades
do domínio.

**Exemplo:** após obter o hash da KRBTGT por DCSync ou acesso ao banco
do AD, o invasor forja um TGT e o utiliza para solicitar tickets de
serviço.

**Detecção:** tickets com características incompatíveis com a política e
a realidade do domínio, identidades/IDs inconsistentes, tempos de
validade anômalos, uso incomum de contas privilegiadas e correlação com
possível comprometimento da KRBTGT. A detecção pode ser difícil, pois o
ticket pode parecer válido.

**Mitigação:** tratar a exposição da KRBTGT como comprometimento grave;
investigar o caminho de obtenção do segredo, remover persistência e
planejar rotação controlada da senha da KRBTGT em duas etapas,
respeitando replicação e recomendações Microsoft.

**Não confundir:** Golden Ticket é TGT forjado com segredo KRBTGT e
afeta o domínio; Silver Ticket é TGS forjado com segredo da conta de
serviço e tende a ter escopo mais restrito.

### 4.3.8 Silver Ticket

**Definição:** ticket de serviço TGS forjado usando o segredo da conta
associada ao serviço, sem precisar interagir com o KDC para criar aquele
ticket.

**Exemplo:** segredo de uma conta de serviço de aplicação é comprometido
e o atacante forja ticket para acessar o serviço correspondente.

**Detecção:** autenticações no serviço sem o padrão correspondente no
KDC, anomalias de ticket e atividade incompatível com a identidade. A
visibilidade varia conforme o serviço e a auditoria.

**Mitigação:** proteger e rotacionar segredos de contas de serviço,
preferir gMSA, reduzir privilégios e monitorar os serviços que aceitam
Kerberos.

**Não confundir:** Golden Ticket usa segredo KRBTGT e forja TGT; Silver
Ticket usa segredo de serviço e forja TGS.

### 4.3.9 DCSync

**Definição:** técnica que abusa de direitos de replicação do AD para
simular um controlador de domínio e solicitar dados replicáveis,
incluindo hashes de senhas.

**Exemplo:** uma conta comprometida recebeu indevidamente
`Replicating Directory Changes All` na raiz do domínio; o invasor usa
esse direito para obter material de autenticação.

**Detecção:** correlacionar eventos 4662 e direitos de replicação com
origem, identidade e contexto; revisar ACLs da raiz do domínio e
identificar contas não-DC com esses direitos.

**Mitigação:** remover direitos de replicação desnecessários, proteger
contas privilegiadas, auditar alterações de ACL e restringir a
administração do diretório.

**Não confundir:** DCSync não exige necessariamente copiar fisicamente
`NTDS.dit`; utiliza o mecanismo de replicação. A replicação legítima
entre DCs, por sua vez, é operação normal.

### 4.3.10 NTDS.dit theft

**Definição:** obtenção não autorizada do banco de dados do AD DS,
diretamente no DC ou por meio de backup, snapshot ou cópia exposta.

**Exemplo:** um invasor acessa um compartilhamento de backup e obtém uma
cópia do banco do diretório e material necessário para interpretar seus
segredos.

**Detecção:** acesso incomum a arquivos e backups, operações de
backup/exportação fora do padrão, volume de leitura e cópia anormal,
acesso a compartilhamentos restritos.

**Mitigação:** proteger DCs e backups, restringir operadores,
criptografar cópias, usar armazenamento imutável e monitorar acessos.

**Não confundir:** DCSync usa protocolo/direitos de replicação; roubo de
NTDS.dit envolve acesso ao arquivo/banco. Ambos podem expor hashes e
levar a comprometimento amplo.

### 4.3.11 DCShadow

**Definição:** técnica que registra ou simula um controlador de domínio
não autorizado para introduzir alterações no diretório por meio de
mecanismos de replicação.

**Exemplo:** um invasor com privilégios elevados tenta registrar
metadados de um DC rogue e propagar uma alteração que não foi feita pelo
fluxo administrativo normal.

**Detecção:** alterações inesperadas em objetos de
configuração/topologia de replicação, novos objetos relacionados a DCs,
mudanças de metadados e divergências entre inventário e diretório.

**Mitigação:** restringir privilégios capazes de registrar DCs,
monitorar alterações na partição Configuration, manter inventário de DCs
e revisar permissões.

**Não confundir:** DCSync busca dados por replicação; DCShadow procura
injetar alterações simulando um DC. São técnicas diferentes, embora
ambas abusem do modelo de replicação.

### 4.3.12 Abuso de GPO e ACL

**Definição:** exploração de permissões excessivas para alterar uma GPO,
seu vínculo, seus arquivos no SYSVOL ou ACLs de objetos, fazendo com que
código ou configurações maliciosas sejam aplicadas a
computadores/usuários.

**Exemplo:** um operador sem necessidade de alterar a GPO de DCs recebe
permissão de edição e modifica uma configuração que executa um script em
todos os controladores.

**Detecção:** eventos de alteração de GPO e objetos de diretório,
mudanças inesperadas em SYSVOL, alterações de vínculo, diferenças em
versões e autoria das políticas.

**Mitigação:** limitar editores, separar aprovação e implantação,
monitorar mudanças, versionar GPOs e revisar permissões de escrita no
SYSVOL.

**Não confundir:** alterar uma GPO não é necessariamente alterar a ACL
do objeto GPO. São superfícies relacionadas, mas distintas:
conteúdo/configuração e controle de quem pode administrá-la.

### 4.3.13 Shadow Credentials

**Definição:** abuso do atributo `msDS-KeyCredentialLink` para associar
material de chave a uma conta, podendo permitir autenticação baseada em
chave em cenários compatíveis.

**Exemplo:** uma identidade com permissão indevida de escrita altera o
atributo de uma conta privilegiada e estabelece um método alternativo de
autenticação.

**Detecção:** auditoria de alterações no atributo, especialmente em
contas sensíveis; verificar quem realizou a mudança, origem e
justificativa.

**Mitigação:** restringir escrita no atributo, auditar mudanças e
revisar ACLs de contas privilegiadas.

**Não confundir:** Shadow Credentials não é sinônimo de redefinir senha
nem de adicionar usuário a grupo. É alteração de material de chave
associado à identidade.

## 4.4 Construção de regras de detecção

Uma regra útil deve conter: 1. **Ativo/identidade:** qual conta, DC,
grupo ou objeto está sendo monitorado. 2. **Evento ou comportamento:**
qual ação ocorreu. 3. **Contexto:** origem, horário, privilégio, volume
e histórico. 4. **Condição de alerta:** o que torna o evento anômalo. 5.
**Severidade e resposta:** ação esperada da equipe. 6. **Exceções
controladas:** contas de automação e janelas de manutenção documentadas.

**Exemplo de lógica de correlação:** alertar quando uma conta que não é
conta de computador de DC nem identidade administrativa autorizada gera
operações de replicação sensíveis, especialmente se o logon tiver origem
em estação de usuário.

**Boa prática:** não basear detecção somente em IOC estático ou nome de
ferramenta. Um invasor pode usar ferramentas legítimas do Windows e APIs
nativas; o comportamento e o contexto são fundamentais.

------------------------------------------------------------------------

# 5. Mitigação de ataques ao Active Directory

Mitigar não é apenas bloquear uma técnica conhecida. É eliminar o
caminho de ataque, reduzir privilégios, corrigir a causa raiz, remover
persistência e validar que o ambiente voltou a um estado confiável.

## 5.1 Medidas preventivas por classe de risco

  -----------------------------------------------------------------------
  Risco                   Controles prioritários  Exemplo
  ----------------------- ----------------------- -----------------------
  Roubo de credenciais    PAW, MFA, contas        Impedir que Domain
  privilegiadas           separadas, Credential   Admin faça logon em
                          Guard, restrição de     estação de usuário.
                          logon e proteção de     
                          LSASS.                  

  Abuso de Kerberos       Pré-autenticação, gMSA, Eliminar contas de
                          senhas fortes, revisão  serviço com senha fraca
                          de SPNs e delegação.    e SPN desnecessário.

  DCSync                  Revisar direitos de     Apenas DCs e
                          replicação e ACLs da    identidades
                          raiz do domínio.        estritamente
                                                  justificadas mantêm
                                                  direitos de replicação.

  Abuso de GPO            Controle de editores,   Mudança em GPO de DC
                          aprovação,              exige dupla aprovação e
                          versionamento e         trilha de auditoria.
                          auditoria.              

  Comprometimento de DC   Hardening, segmentação, RDP permitido apenas de
                          patching, EDR e         jump server/PAW.
                          administração           
                          segregada.              

  Roubo de backup         Criptografia,           Backup de DC não fica
                          imutabilidade,          em compartilhamento
                          segregação de           gravável por
                          credenciais e           administradores comuns.
                          monitoramento.          

  Persistência no         Auditoria de objetos,   Revisão periódica de
  diretório               grupos, ACLs, trusts,   contas e permissões
                          GPOs, SPNs e atributos  recém-alteradas.
                          sensíveis.              
  -----------------------------------------------------------------------

## 5.2 Resposta a incidente envolvendo AD

### 5.2.1 Contenção

**Objetivo:** impedir que o invasor continue expandindo o
comprometimento sem destruir evidências ou interromper
indiscriminadamente serviços críticos.

Ações possíveis, conforme o cenário: - isolar endpoints e servidores de
origem comprometidos; - desabilitar ou restringir contas suspeitas,
preservando evidências; - revogar sessões/tickets quando aplicável e
encerrar sessões remotas; - bloquear fluxos de administração não
autorizados; - impedir acesso a backups e ferramentas de gestão
comprometidas; - preservar logs dos DCs, EDR, firewall, DNS, hipervisor
e backup.

**Exemplo:** uma conta de serviço apresenta DCSync a partir de uma
estação comum. A equipe isola a estação, restringe a conta, preserva os
logs e verifica se a permissão de replicação foi concedida
indevidamente.

**Cuidado:** redefinir senhas sem entender a persistência pode não
expulsar o invasor. Tickets, sessões, contas adicionais, ACLs e GPOs
maliciosas podem manter o acesso.

### 5.2.2 Erradicação

**Objetivo:** remover a causa e os mecanismos de persistência.

Verificações: - grupos privilegiados e membros indiretos; - ACLs
perigosas e direitos de replicação; - contas, SPNs e credenciais de
serviço; - GPOs e arquivos SYSVOL; - delegações Kerberos e atributos de
chave; - trusts e objetos de DC; - tarefas, serviços, agentes e
ferramentas administrativas; - backups, snapshots e credenciais de
plataformas de gestão.

**Exemplo:** além de desabilitar a conta comprometida, a equipe remove a
ACE que concedia replicação, corrige a GPO alterada e verifica se a
mesma permissão foi concedida a outras identidades.

### 5.2.3 Recuperação e validação

**Objetivo:** restabelecer o serviço a partir de estado confiável e
confirmar que o atacante perdeu os meios de persistência.

-   restaurar DCs a partir de backups conhecidos e confiáveis, conforme
    procedimento suportado;
-   validar saúde e replicação do AD;
-   revisar trusts, DNS, SYSVOL, GPOs e contas privilegiadas;
-   rotacionar segredos expostos conforme plano de resposta;
-   monitorar intensivamente após a recuperação;
-   documentar evidências, causa raiz e melhorias.

**Pegadinha:** restaurar um DC não garante que o domínio esteja limpo.
Se o invasor manteve persistência em outro DC, conta, GPO, ACL, backup
ou sistema de gerenciamento, a restauração isolada pode reintroduzir o
problema.

## 5.3 Rotação da senha KRBTGT

**Definição:** a rotação da senha da conta KRBTGT invalida, após o ciclo
adequado de replicação e expiração, tickets TGT assinados com chaves
antigas. É uma ação relevante quando há suspeita de comprometimento do
segredo da conta.

**Por que normalmente são necessárias duas redefinições:** o AD mantém
histórico de senha da KRBTGT para permitir validação de tickets emitidos
com a senha anterior durante a transição. A segunda redefinição,
realizada após a primeira ter sido replicada e respeitado o intervalo
operacional recomendado, remove a dependência da chave anterior.

**Exemplo:** após evidência de Golden Ticket, a equipe planeja a rotação
em duas etapas, verifica saúde e replicação entre todos os DCs e
acompanha o impacto nos serviços.

**Cuidados fundamentais:** - não executar duas redefinições em sequência
sem permitir replicação e respeitar a orientação operacional; -
verificar todos os DCs e eventuais DCs desconectados; - planejar o
impacto sobre autenticação e serviços; - investigar e remover a origem
do comprometimento antes/de forma coordenada com a rotação; - seguir a
documentação Microsoft específica para o procedimento e a ferramenta
adotada.

**Não confundir:** a rotação de KRBTGT não substitui a redefinição de
senhas de contas de usuários/serviços que também foram expostas.
Tampouco corrige ACLs ou GPOs maliciosas.

## 5.4 Quando considerar reconstrução do domínio

Se houver evidência de exposição ampla de segredos do diretório --- por
exemplo, cópia não autorizada de `NTDS.dit`, comprometimento de KRBTGT,
trusts e chaves relevantes --- a organização deve avaliar a extensão da
violação e se ainda é possível restabelecer confiança.

Em situações graves, pode ser necessário reconstruir o domínio/floresta,
migrar identidades e recursos para uma estrutura nova e invalidar
segredos e relações de confiança comprometidos. Essa decisão depende de
evidências, criticidade, capacidade de recuperação e orientação
especializada.

**Pegadinha:** "redefinir a senha do Domain Admin" não equivale a
recuperar a confiança do domínio. O comprometimento pode incluir hashes
de usuários, computadores, contas de serviço, KRBTGT, trusts, chaves
DPAPI e outros segredos.

## 5.5 Plano de mitigação contínua

Uma rotina consultiva pode ser organizada em ciclos:

1.  **Inventariar:** DCs, versões, sites, trusts, contas, grupos, GPOs,
    SPNs, serviços e sistemas Tier 0.
2.  **Avaliar exposição:** configurações frágeis, protocolos legados,
    ACLs, delegações, contas sem responsável e caminhos de privilégio.
3.  **Priorizar:** risco, criticidade do ativo, exposição,
    explorabilidade, impacto e facilidade de detecção.
4.  **Corrigir:** remover privilégios excessivos, endurecer DCs,
    corrigir protocolos e proteger backups.
5.  **Instrumentar:** auditoria avançada, EDR, SIEM, alertas e
    sincronização de horário.
6.  **Testar:** simulações autorizadas, revisão de regras, restauração
    de backup e exercícios de resposta.
7.  **Reavaliar:** verificar desvio de configuração, novas contas, novas
    GPOs e mudanças de topologia.

------------------------------------------------------------------------

# 6. Matriz comparativa de conceitos frequentemente confundidos

  -------------------------------------------------------------------------------
  Conceitos               Diferença essencial             Exemplo/atalho para
                                                          prova
  ----------------------- ------------------------------- -----------------------
  **AD DS × Entra ID**    AD DS é serviço de diretório    GPO e OU são conceitos
                          local baseado em domínio; Entra centrais do AD DS;
                          ID é serviço de identidade em   Conditional Access é
                          nuvem.                          recurso do Entra ID.

  **Domínio × floresta**  Domínio é unidade               Uma floresta pode
                          administrativa; floresta é      conter vários domínios.
                          limite estrutural mais amplo.   

  **DC × servidor         DC hospeda AD DS; servidor      Nem todo servidor
  membro**                membro apenas integra o         associado ao domínio é
                          domínio.                        controlador.

  **OU × grupo**          OU organiza objetos e recebe    Colocar um usuário em
                          GPO/delegação; grupo reúne      OU não o torna
                          identidades para atribuição de  automaticamente membro
                          permissões.                     de grupo.

  **GPO × ACL**           GPO aplica configurações; ACL   GPO pode configurar
                          define permissões sobre         direitos, mas não é
                          objetos/recursos.               sinônimo de ACL.

  **Autenticação ×        Identidade comprovada × ações   Login válido não
  autorização**           permitidas.                     implica acesso a todo
                                                          recurso.

  **TGT × TGS**           TGT permite pedir tickets; TGS  Golden Ticket forja
                          autoriza acesso a serviço       TGT; Silver Ticket
                          específico.                     forja TGS.

  **Kerberoasting ×       TGS/SPN × conta sem             Kerberoasting mira
  AS-REP Roasting**       pré-autenticação.               contas de serviço;
                                                          AS-REP Roasting mira
                                                          contas com
                                                          pré-autenticação
                                                          desabilitada.

  **PtH × PtT**           Reutiliza hash NTLM × reutiliza Hash não é ticket.
                          ticket Kerberos.                

  **Golden × Silver       Segredo KRBTGT/TGT × segredo de Golden tem potencial de
  Ticket**                serviço/TGS.                    impacto no domínio;
                                                          Silver tende a escopo
                                                          de serviço.

  **DCSync × NTDS.dit     Abuso de direitos/protocolo de  Ambos podem expor
  theft**                 replicação × obtenção do        hashes, mas os caminhos
                          arquivo do banco.               técnicos são
                                                          diferentes.

  **DCSync × DCShadow**   Solicitar dados via replicação  Um é extração; o outro
                          × injetar alterações simulando  é manipulação do
                          DC.                             diretório.

  **Delegação Kerberos ×  Permite serviço atuar em nome   São mecanismos
  delegação               de usuário × distribui          distintos.
  administrativa**        tarefas/permissões              
                          administrativas.                

  **FGPP × GPO de senha** PSO aplicado a usuários/grupos  FGPP não é simplesmente
                          × política de domínio           uma GPO por OU.
                          tradicional via GPO.            

  **Backup × snapshot**   Cópia de recuperação com        Snapshot isolado não é
                          retenção e proteção × estado    estratégia de backup.
                          pontual de VM.                  

  **Hardening ×           Reduz superfície/configuração   Um sistema atualizado
  patching**              insegura × corrige falhas       pode continuar mal
                          conhecidas.                     configurado.

  **Detecção ×            Identifica                      EDR/SIEM não substitui
  prevenção**             comportamento/comprometimento × privilégio mínimo e
                          busca impedir a ocorrência.     segmentação.
  -------------------------------------------------------------------------------

------------------------------------------------------------------------

# 7. Checklist consultivo de avaliação de segurança do AD

Use como roteiro de avaliação. Marque **Atende**, **Parcial**, **Não
atende** ou **Não aplicável**, registrando evidência, responsável, risco
e prazo.

## 7.1 Controladores de domínio

-   [ ] Inventário completo de DCs, versões, sites e funções.
-   [ ] Sistemas operacionais suportados e atualizados.
-   [ ] Instalação mínima (preferencialmente Server Core quando viável).
-   [ ] DCs dedicados, sem aplicações ou serviços desnecessários.
-   [ ] Print Spooler desabilitado quando não necessário.
-   [ ] SMBv1 desabilitado.
-   [ ] Navegação e acesso geral à Internet bloqueados/restritos.
-   [ ] RDP e administração remota limitados a origens autorizadas.
-   [ ] Firewall de host e segmentação revisados.
-   [ ] Administração de virtualização e backup protegida como Tier 0.

## 7.2 Identidades e privilégios

-   [ ] Contas administrativas separadas das contas cotidianas.
-   [ ] MFA para acessos administrativos, quando tecnicamente aplicável.
-   [ ] PAWs ou hosts administrativos seguros.
-   [ ] Domain Admins/Enterprise Admins/Administrators revisados.
-   [ ] Grupos privilegiados com poucos membros e justificativa formal.
-   [ ] Operadores recebem delegação granular, não privilégios globais.
-   [ ] Contas inativas, órfãs e compartilhadas tratadas.
-   [ ] Contas de serviço inventariadas, com responsável e privilégio
    mínimo.
-   [ ] gMSA adotada quando compatível.
-   [ ] Direitos de replicação limitados e revisados.
-   [ ] Contas privilegiadas protegidas contra logon em endpoints de
    menor confiança.

## 7.3 Políticas e protocolos

-   [ ] GPOs de DCs dedicadas, documentadas e testadas.
-   [ ] Precedência, herança, filtros e vínculos de GPO revisados.
-   [ ] Alterações de GPO aprovadas e auditadas.
-   [ ] Política de senha e bloqueio revisada.
-   [ ] FGPP/PSOs avaliados para grupos sensíveis.
-   [ ] Pré-autenticação Kerberos habilitada, salvo exceção aprovada.
-   [ ] SPNs e delegações Kerberos inventariados.
-   [ ] NTLM reduzido e monitorado.
-   [ ] LDAP signing e channel binding avaliados e aplicados com
    compatibilidade.
-   [ ] SMB signing e versões de SMB revisados.
-   [ ] ACLs de OUs, GPOs, raiz do domínio e objetos privilegiados
    avaliadas.

## 7.4 Detecção e resposta

-   [ ] Advanced Audit Policy configurada nos DCs.
-   [ ] Eventos encaminhados a repositório central/SIEM.
-   [ ] Retenção, integridade e acesso aos logs definidos.
-   [ ] Alertas para mudanças em grupos privilegiados.
-   [ ] Alertas para criação/reativação de contas sensíveis.
-   [ ] Monitoramento de direitos de replicação e possíveis DCSync.
-   [ ] Monitoramento de SPNs, pré-autenticação e solicitações Kerberos
    anômalas.
-   [ ] Auditoria de GPO, SYSVOL, ACLs e atributos sensíveis.
-   [ ] Relógios sincronizados e fontes de tempo confiáveis.
-   [ ] Plano de resposta a comprometimento do AD documentado e
    exercitado.

## 7.5 Backups e recuperação

-   [ ] Backups de DC protegidos, criptografados e com acesso restrito.
-   [ ] Cópias imutáveis/offline ou controles equivalentes contra
    ransomware.
-   [ ] Credenciais de backup segregadas do domínio.
-   [ ] Restauração testada periodicamente.
-   [ ] Procedimento de recuperação de AD DS documentado.
-   [ ] Procedimento de rotação KRBTGT conhecido e validado.
-   [ ] Critérios para reconstrução de domínio/floresta definidos.

------------------------------------------------------------------------

# 8. Pegadinhas de prova: afirmações para julgar

1.  **"Todo servidor membro do domínio é um controlador de domínio."**
    --- **Errado.** Um servidor membro participa do domínio, mas não
    necessariamente hospeda AD DS.
2.  **"Uma OU é equivalente a um grupo de segurança."** --- **Errado.**
    OU organiza objetos, permite delegação e recebe GPOs; grupo reúne
    identidades para permissões.
3.  **"O comprometimento de um DC pode comprometer a confiança de todo o
    domínio."** --- **Certo.** O DC mantém o diretório e participa da
    emissão/validação de credenciais.
4.  **"A aplicação de patches elimina a necessidade de hardening."** ---
    **Errado.** Patching e hardening tratam riscos diferentes e
    complementares.
5.  **"Kerberoasting depende de uma conta com pré-autenticação Kerberos
    desabilitada."** --- **Errado.** Essa condição está associada a
    AS-REP Roasting.
6.  **"DCSync exige necessariamente acesso físico ao arquivo
    NTDS.dit."** --- **Errado.** A técnica abusa de direitos de
    replicação.
7.  **"Golden Ticket é forjado com o segredo da conta KRBTGT."** ---
    **Certo.**
8.  **"Silver Ticket possui, em regra, o mesmo escopo de domínio de um
    Golden Ticket."** --- **Errado.** Está associado ao segredo de uma
    conta de serviço e a um serviço específico.
9.  **"A existência de um evento 4769 comprova Kerberoasting."** ---
    **Errado.** Solicitações TGS são normais; é necessário avaliar
    padrão e contexto.
10. **"Uma conta sem associação a Domain Admins não pode ter privilégios
    equivalentes."** --- **Errado.** ACLs, direitos de replicação e
    delegações podem conceder capacidades críticas.
11. **"MFA torna desnecessária a separação de contas administrativas."**
    --- **Errado.** MFA e separação de contas são controles
    complementares.
12. **"A cópia de backup de um DC deve ser protegida com rigor
    semelhante ao próprio DC."** --- **Certo.** Pode conter o banco do
    diretório e segredos.
13. **"Uma GPO vinculada a uma OU aplica-se necessariamente a todos os
    objetos da OU."** --- **Errado.** Filtros, permissões, tipo de
    configuração e processamento podem limitar a aplicação.
14. **"A rotação da senha KRBTGT, isoladamente, remove qualquer
    persistência no AD."** --- **Errado.** Persistência pode existir em
    contas, ACLs, GPOs, trusts e outros mecanismos.
15. **"A auditoria de eventos deve ser centralizada e correlacionada."**
    --- **Certo.** Logs locais isolados são mais vulneráveis a perda e
    dificultam correlação.

------------------------------------------------------------------------

# 9. Referências técnicas e teóricas

As referências abaixo fundamentam conceitos e recomendações.
Documentação de produto deve ser consultada para parâmetros exatos e
procedimentos operacionais, pois versões do Windows Server e
configurações do domínio podem alterar detalhes.

## 9.1 Microsoft Learn

1.  **Best practices for securing Active Directory** --- princípios
    gerais de redução de superfície de ataque, proteção de credenciais,
    administração segura, monitoramento e planejamento para
    comprometimento.\
    https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory

2.  **Securing Domain Controllers Against Attack** --- segurança física,
    sistema operacional, configuração segura, RDP, patching, acesso à
    Internet e recomendações específicas para DCs.\
    https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/securing-domain-controllers-against-attack

3.  **AD DS Tier Model for Privileged Access Security in Windows
    Server** --- classificação de ativos e identidades, Tier 0, PAWs,
    segregação administrativa e validação contínua.\
    https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model

4.  **Reducing the Active Directory Attack Surface** --- grupos
    privilegiados, privilégios, contas e caminhos de administração.\
    https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/reducing-the-active-directory-attack-surface

5.  **Audit Policy Recommendations** --- recomendações para auditoria do
    AD e do Windows.\
    https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations

6.  **Microsoft Security Compliance Toolkit** --- baselines e
    ferramentas para avaliar/aplicar configurações de segurança do
    Windows.\
    https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10

## 9.2 MITRE ATT&CK

A MITRE ATT&CK oferece uma taxonomia de táticas e técnicas observadas em
operações adversárias. É especialmente útil para organizar hipóteses de
detecção e relacionar eventos a comportamentos.

-   **DCSync --- T1003.006:**
    https://attack.mitre.org/techniques/T1003/006/
-   **Golden Ticket --- T1558.001:**
    https://attack.mitre.org/techniques/T1558/001/
-   **Silver Ticket --- T1558.002:**
    https://attack.mitre.org/techniques/T1558/002/
-   **Kerberoasting --- T1558.003:**
    https://attack.mitre.org/techniques/T1558/003/
-   **AS-REP Roasting --- T1558.004:**
    https://attack.mitre.org/techniques/T1558/004/
-   **Pass the Ticket --- T1550.003:**
    https://attack.mitre.org/techniques/T1550/003/

## 9.3 Orientação intergovernamental

**Australian Signals Directorate (ASD/ACSC), CISA, NSA, Canadian Centre
for Cyber Security, NCSC-NZ e NCSC-UK --- Detecting and mitigating
Active Directory compromises.**

Guia conjunto que descreve técnicas de comprometimento, sinais de
detecção, mitigação, proteção de backups, KRBTGT, privilégios e
recuperação. É uma referência especialmente útil para transformar o
conteúdo conceitual em controles verificáveis.

-   Página da publicação:
    https://www.cyber.gov.au/publication/detecting-and-mitigating-active-directory-compromises
-   PDF:
    https://www.cyber.gov.au/sites/default/files/2024-09/PROTECT-Detecting-and-Mitigating-Active-Directory-Compromises.pdf

## 9.4 CIS Benchmarks

**CIS Microsoft Windows Server Benchmark** --- referência complementar
para configuração segura do sistema operacional Windows Server. Deve ser
aplicado considerando versão, função do servidor, compatibilidade e
risco operacional.

https://www.cisecurity.org/cis-benchmarks

------------------------------------------------------------------------

## 10. Síntese final

A segurança do Active Directory depende de proteger simultaneamente:

1.  **O plano de controle:** DCs, floresta, replicação, DNS e
    infraestrutura que administra identidades.
2.  **As identidades privilegiadas:** contas, grupos, credenciais,
    sessões, PAWs e ferramentas de Tier 0.
3.  **As políticas e relações:** GPOs, ACLs, delegações, trusts, SPNs e
    configurações de autenticação.
4.  **A visibilidade:** auditoria avançada, logs centralizados, EDR,
    SIEM e detecção comportamental.
5.  **A capacidade de recuperação:** backups protegidos, procedimentos
    testados, rotação de segredos e critérios de reconstrução.

A ideia central para prova e para consultoria é que **o Active Directory
deve ser tratado como infraestrutura crítica de identidade**. Não basta
proteger o servidor fisicamente ou instalar atualizações: é necessário
controlar quem pode administrar o diretório, de onde pode fazê-lo, quais
permissões possui, que alterações realiza e como a organização detectará
e recuperará um comprometimento.
