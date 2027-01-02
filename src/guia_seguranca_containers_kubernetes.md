# 4. Segurança de nuvem, contêineres e ambientes de orquestração

## Escopo e orientação de estudo

Este material desenvolve os itens **4.6 a 4.11** do edital. A
organização é semântica: primeiro são apresentados os componentes e
mecanismos da plataforma; em seguida, a cadeia de fornecimento de
imagens e segredos; depois, isolamento e políticas de rede; segurança de
CI/CD; e, por fim, monitoramento, detecção e proteção em tempo de
execução.

A palavra *contêiner* designa, neste contexto, uma unidade de
empacotamento e execução de aplicações que compartilha o kernel do
sistema operacional hospedeiro, mas dispõe de mecanismos de isolamento.
Um contêiner não equivale a uma máquina virtual: em geral, a VM
virtualiza uma máquina e executa um kernel próprio, enquanto o contêiner
utiliza o kernel do host.

> **Princípio central:** a segurança de contêineres não se resume à
> imagem. Ela abrange o código, as dependências, a imagem, o registro, a
> implantação, a configuração do orquestrador, a identidade, a rede, os
> segredos, o host e o comportamento em execução.

------------------------------------------------------------------------

# 4.6. Segurança de contêineres e Kubernetes

## 4.6.1. Fundamentos de contêineres

### Contêiner

**Definição.** Contêiner é uma instância isolada de um processo ou
conjunto de processos, executada a partir de uma imagem e apoiada em
recursos do kernel do sistema operacional. No Linux, mecanismos como
*namespaces* e *control groups* (cgroups) contribuem, respectivamente,
para isolamento de visões de recursos e limitação/contabilização de
recursos.

**Exemplo.** Uma aplicação web é executada em um contêiner que possui
seu próprio namespace de processos e uma visão restrita do sistema de
arquivos, sem precisar de um kernel separado.

**Não confundir.** - **Contêiner × máquina virtual:** o contêiner
compartilha o kernel do host; a VM normalmente executa um sistema
operacional convidado com kernel próprio. - **Contêiner × imagem:** a
imagem é o artefato/template; o contêiner é a instância criada a partir
dela. - **Contêiner × Pod:** no Kubernetes, o Pod é a menor unidade
implantável e pode conter um ou mais contêineres que compartilham
recursos, como rede e volumes.

**Referências.** NIST SP 800-190; documentação Kubernetes sobre Pods;
documentação do kernel Linux sobre namespaces e cgroups.

### Namespaces

**Definição.** Namespaces são mecanismos do kernel Linux que isolam a
visão de determinados recursos do sistema, fazendo com que processos em
um namespace tenham uma percepção restrita de recursos como processos,
interfaces de rede, pontos de montagem, hostname e IPC.

**Exemplo.** Um processo dentro de um contêiner vê apenas os processos
de seu namespace PID, em vez de visualizar todos os processos do host.

**Não confundir.** - **Namespace × cgroup:** namespaces isolam a
visão/escopo de recursos; cgroups organizam, limitam e contabilizam o
consumo de recursos. - **Namespace Linux × namespace Kubernetes:** o
primeiro é um mecanismo do kernel; o segundo é um agrupamento lógico de
recursos da API do Kubernetes para delegação, organização e controle de
acesso. Não são o mesmo objeto.

### Control groups (cgroups)

**Definição.** cgroups são mecanismos do kernel Linux para organizar
processos em grupos e controlar ou contabilizar o uso de recursos, como
CPU, memória e I/O.

**Exemplo.** Um contêiner recebe limite de memória; se ultrapassá-lo,
pode sofrer encerramento por falta de memória (*OOM kill*), conforme a
configuração e as condições do host.

**Não confundir.** cgroups não fornecem, por si sós, isolamento completo
de segurança nem substituem namespaces, controles de acesso ou políticas
de segurança.

### Runtime de contêineres

**Definição.** É o componente responsável por executar e gerenciar
contêineres. A arquitetura pode separar um runtime de alto nível, que
integra imagens e gerenciamento, de um runtime de baixo nível, que cria
e executa os processos isolados.

**Exemplo.** O Kubernetes instrui um runtime compatível com a Container
Runtime Interface (CRI), como containerd ou CRI-O, a iniciar um
contêiner.

**Não confundir.** - **Runtime × imagem:** runtime executa; imagem
fornece o conteúdo e metadados usados para criar o contêiner. -
**Runtime × orquestrador:** o runtime executa contêineres em um nó; o
Kubernetes coordena workloads e recursos em um cluster. - **Docker
Engine × Kubernetes:** Kubernetes não exige Docker Engine como runtime.
A integração histórica via dockershim foi removida do Kubernetes a
partir da versão 1.24; runtimes CRI são utilizados diretamente.

## 4.6.2. Controles de segurança de contêineres

### Princípio do menor privilégio

**Definição.** Cada processo, contêiner, usuário ou componente deve
receber somente as permissões e os recursos estritamente necessários à
sua função.

**Exemplo.** Uma API que apenas lê arquivos de configuração não deve
executar como root nem receber permissão para alterar o sistema de
arquivos do contêiner.

**Não confundir.** Executar como usuário não-root é uma medida
importante, mas não equivale automaticamente a menor privilégio:
capacidades Linux, permissões de arquivos, acesso a sockets, volumes e
permissões do host também precisam ser avaliados.

### Execução como usuário não-root

**Definição.** Configuração que evita executar o processo principal do
contêiner com UID 0 (root), reduzindo o impacto de comprometimento da
aplicação.

**Exemplo.** Definir `runAsNonRoot: true` e `runAsUser: 10001` no
contexto de segurança de um Pod, quando a imagem e a aplicação
suportarem essa identidade.

**Não confundir.** `runAsNonRoot` não impede que um processo explore
vulnerabilidades do kernel ou obtenha privilégios por outras falhas.
Também não substitui a remoção de capacidades desnecessárias.

### Linux capabilities

**Definição.** São divisões granulares de privilégios tradicionalmente
associados ao superusuário root. Permitem conceder ou retirar operações
privilegiadas específicas.

**Exemplo.** Uma aplicação web comum não precisa de `NET_ADMIN`; essa
capacidade deve ser removida para evitar que o processo altere
configurações de rede.

**Não confundir.** Capabilities não são permissões de API do Kubernetes
nem papéis RBAC. São controles no nível do sistema operacional Linux.

### Seccomp

**Definição.** Seccomp (*secure computing mode*) é um mecanismo do
kernel Linux que restringe as chamadas de sistema (*system calls*) que
um processo pode realizar, normalmente por meio de filtros.

**Exemplo.** Aplicar um perfil seccomp que bloqueie chamadas de sistema
não necessárias à aplicação, reduzindo a superfície de ataque caso ela
seja comprometida.

**Não confundir.** Seccomp restringe chamadas de sistema; AppArmor e
SELinux aplicam políticas de controle de acesso obrigatório (MAC) a
operações sobre recursos, como arquivos e objetos do sistema.

### AppArmor e SELinux

**Definição.** São mecanismos de controle de acesso obrigatório que
aplicam políticas de segurança para restringir as operações que
processos podem executar sobre recursos do sistema.

**Exemplo.** Um perfil AppArmor impede que um processo de um contêiner
leia arquivos sensíveis do host, mesmo que uma configuração permissiva
de montagem tenha ampliado sua visibilidade.

**Não confundir.** São controles adicionais ao isolamento por namespaces
e cgroups. Não são runtimes, nem substituem a configuração segura de
volumes, usuários e capabilities.

### Sistema de arquivos somente leitura

**Definição.** Configuração que impede alterações no sistema de arquivos
raiz do contêiner durante a execução, salvo em pontos de escrita
explicitamente disponibilizados.

**Exemplo.** Uma aplicação recebe `readOnlyRootFilesystem: true` e
utiliza um volume temporário específico para arquivos temporários.

**Não confundir.** Sistema de arquivos raiz somente leitura não
significa que todos os volumes montados sejam somente leitura. Cada
volume deve ser configurado e avaliado separadamente.

### Evitar modos privilegiados e montagens perigosas

**Definição.** Contêineres privilegiados e montagens de recursos
sensíveis do host ampliam significativamente o acesso do workload ao
sistema hospedeiro.

**Exemplo.** Evitar `privileged: true` e não montar
`/var/run/docker.sock` dentro de um contêiner de aplicação: o acesso ao
socket do daemon pode permitir operações equivalentes a controle elevado
sobre o host.

**Não confundir.** Um contêiner privilegiado não é simplesmente um
contêiner que executa como root. O modo privilegiado concede um conjunto
muito mais amplo de acessos ao host.

## 4.6.3. Kubernetes: arquitetura e superfície de segurança

### Cluster Kubernetes

**Definição.** Um cluster Kubernetes é composto pelo plano de controle
(*control plane*) e por nós (*nodes*) que executam as cargas de
trabalho. O plano de controle mantém o estado desejado e coordena o
cluster; os nós executam Pods.

**Exemplo.** O plano de controle recebe uma declaração de Deployment com
três réplicas e coordena a criação dos Pods nos nós disponíveis.

**Não confundir.** Cluster é o conjunto de componentes e nós; Pod é uma
unidade implantável; Deployment é um recurso declarativo que gerencia
réplicas e atualizações de Pods.

### API Server

**Definição.** O kube-apiserver expõe a API do Kubernetes e constitui o
ponto central de comunicação e validação de operações sobre os objetos
do cluster.

**Exemplo.** Um operador envia uma requisição autenticada para criar um
Deployment; o API Server autentica, autoriza e processa a requisição.

**Não confundir.** API Server não é o scheduler: o primeiro oferece a
API e processa requisições; o scheduler escolhe um nó para Pods ainda
não atribuídos.

### etcd

**Definição.** etcd é o armazenamento distribuído de chave-valor usado
pelo Kubernetes para persistir o estado dos objetos do cluster.

**Exemplo.** Dados de configuração e estado dos recursos Kubernetes são
armazenados no etcd; por isso, seu acesso deve ser restrito e seus
backups protegidos.

**Não confundir.** etcd não é um banco de dados de aplicação nem um
mecanismo de autenticação. Seu comprometimento pode expor ou permitir
modificar informações críticas do cluster.

### Scheduler

**Definição.** O kube-scheduler seleciona um nó apropriado para cada Pod
que ainda não foi atribuído a um nó, considerando recursos e restrições
declaradas.

**Exemplo.** Um Pod com requisito de memória e uma regra de afinidade é
alocado em um nó que satisfaz as condições.

**Não confundir.** O scheduler decide onde executar; o kubelet, no nó
escolhido, atua para que os Pods atribuídos sejam executados conforme a
especificação.

### Kubelet

**Definição.** Agente executado em cada nó, responsável por garantir que
os contêineres descritos nos Pods atribuídos sejam executados e
permaneçam no estado esperado.

**Exemplo.** O kubelet observa a especificação de um Pod e solicita ao
runtime a criação dos contêineres correspondentes.

**Não confundir.** Kubelet não é o plano de controle central e não
substitui o runtime de contêineres.

### RBAC (Role-Based Access Control)

**Definição.** O RBAC do Kubernetes controla o acesso a recursos da API
com base em papéis e associações entre papéis e sujeitos. `Role` e
`ClusterRole` definem permissões; `RoleBinding` e `ClusterRoleBinding`
associam essas permissões a usuários, grupos ou ServiceAccounts.

**Exemplo.** Uma ServiceAccount de um controlador recebe permissão
`get`, `list` e `watch` apenas sobre Pods em um namespace específico.

**Não confundir.** - **Role × ClusterRole:** Role é delimitada a um
namespace; ClusterRole é de escopo de cluster, embora possa ser
vinculada em um namespace por RoleBinding. - **RoleBinding ×
ClusterRoleBinding:** RoleBinding concede permissões no namespace;
ClusterRoleBinding concede permissões em âmbito de cluster. - **RBAC ×
autenticação:** autenticação identifica quem faz a requisição;
autorização (por exemplo, RBAC) decide o que pode fazer.

### ServiceAccount

**Definição.** Identidade não humana utilizada por processos e workloads
dentro do Kubernetes para interagir com a API ou outros serviços.

**Exemplo.** Um Pod usa uma ServiceAccount específica para consultar
objetos de configuração necessários à sua função.

**Não confundir.** ServiceAccount não é uma conta de usuário humano.
Tampouco deve receber automaticamente permissões administrativas: sua
autorização deve seguir o menor privilégio.

### Admission control

**Definição.** Mecanismo que intercepta requisições à API após
autenticação e autorização, podendo validar ou modificar objetos antes
de serem persistidos.

**Exemplo.** Um admission controller rejeita Pods que tentem executar em
modo privilegiado ou que não atendam a uma política obrigatória.

**Não confundir.** Admission control não substitui RBAC. RBAC decide se
o sujeito pode realizar a operação; admission control pode impor
requisitos adicionais ao objeto ou à requisição.

### Pod Security Standards (PSS) e Pod Security Admission (PSA)

**Definição.** Pod Security Standards definem níveis de segurança para
Pods: `Privileged`, `Baseline` e `Restricted`. Pod Security Admission é
o mecanismo nativo que aplica esses padrões aos namespaces por meio de
modos como `enforce`, `audit` e `warn`.

**Exemplo.** Um namespace de produção é configurado para aplicar o nível
`restricted`, impedindo a criação de Pods que violem os requisitos desse
perfil.

**Não confundir.** - **PSS × PSA:** PSS descreve os padrões; PSA é o
mecanismo de admissão que os aplica. - **`enforce` × `audit` × `warn`:**
`enforce` bloqueia; `audit` registra violações; `warn` alerta o
solicitante. Um mesmo namespace pode usar os três modos.

### Secrets do Kubernetes

**Definição.** Objetos `Secret` armazenam dados sensíveis, como tokens,
senhas e chaves, e podem ser disponibilizados a workloads por variáveis
de ambiente ou volumes.

**Exemplo.** Um Pod monta um Secret como arquivo para autenticar-se em
um serviço externo.

**Não confundir.** O objeto Secret não garante, sozinho, proteção
criptográfica suficiente. A codificação Base64 usada em manifests ou na
representação do objeto não é criptografia. É necessário proteger o
acesso via RBAC, habilitar criptografia em repouso no armazenamento do
cluster e evitar exposição em logs, manifests e repositórios.

## 4.6.4. Red Hat OpenShift

### OpenShift

**Definição.** Red Hat OpenShift é uma plataforma empresarial de
Kubernetes que integra recursos de desenvolvimento, implantação,
operação e segurança, incluindo componentes e políticas adicionais sobre
a base Kubernetes.

**Exemplo.** Uma equipe publica uma aplicação em um projeto OpenShift,
utiliza o pipeline de build da plataforma e implanta a aplicação em um
Deployment gerenciado pelo cluster.

**Não confundir.** OpenShift não é um orquestrador conceitualmente
independente que substitui Kubernetes: é uma plataforma construída sobre
Kubernetes, com componentes, ferramentas e escolhas de configuração
próprios.

### Project

**Definição.** Em OpenShift, Project é uma abstração que representa um
namespace Kubernetes acrescido de recursos de administração e
experiência da plataforma.

**Exemplo.** Um projeto `pagamentos-prod` agrupa os recursos de uma
aplicação e permite delegar permissões à equipe responsável.

**Não confundir.** Project não é sinônimo de cluster. Um cluster pode
conter muitos projetos.

### Security Context Constraints (SCC)

**Definição.** SCC é um mecanismo específico do OpenShift que controla
aspectos de segurança dos Pods, como execução privilegiada, UID,
capabilities, tipos de volume e acesso ao host.

**Exemplo.** Uma SCC restringe uma aplicação a executar com UID não
privilegiado e impede o uso de host networking.

**Não confundir.** SCC é um mecanismo do OpenShift, não um recurso
nativo genérico do Kubernetes. Não deve ser confundido com Pod Security
Admission/Pod Security Standards, embora ambos tratem de restrições de
segurança de Pods. Em ambientes OpenShift, é importante verificar a
versão e a política efetivamente aplicada.

### Source-to-Image (S2I)

**Definição.** S2I é um processo de build que combina código-fonte com
uma imagem construtora (*builder image*) para produzir uma imagem
executável.

**Exemplo.** O código de uma aplicação é combinado com uma imagem
construtora de Python para gerar uma imagem pronta para implantação.

**Não confundir.** S2I é um fluxo de construção de imagens, não um
mecanismo de execução de contêineres nem uma política de rede. A
segurança depende da origem e integridade da imagem construtora, das
dependências e do processo de build.

### Routes

**Definição.** OpenShift Route é um recurso que expõe um serviço para
acesso externo, por meio de um host e de configuração de roteamento,
podendo incluir terminação TLS.

**Exemplo.** Uma Route publica `app.exemplo.com` e encaminha tráfego
para o Service interno da aplicação.

**Não confundir.** Route é um recurso característico do OpenShift. Não é
idêntico a um Service Kubernetes: Service fornece uma abstração de
acesso à aplicação dentro do cluster; Route oferece uma forma de
exposição externa integrada ao OpenShift.

------------------------------------------------------------------------

# 4.7. Imagens e registros de contêineres

## 4.7.1. Imagens de contêineres

### Imagem de contêiner

**Definição.** Imagem é um artefato imutável, composto por camadas e
metadados, utilizado como base para criar contêineres. Pode conter
sistema de arquivos, bibliotecas, runtime da aplicação e instruções de
inicialização.

**Exemplo.** Uma imagem de API contém o binário da aplicação,
bibliotecas necessárias e metadados que definem o comando de
inicialização.

**Não confundir.** Imagem não é contêiner em execução. Também não é
necessariamente um arquivo monolítico: imagens são normalmente
organizadas em camadas reutilizáveis.

### Camadas (layers)

**Definição.** Camadas são partes do sistema de arquivos da imagem,
geralmente organizadas como camadas somente leitura e reutilizadas entre
imagens.

**Exemplo.** Duas imagens construídas sobre a mesma imagem-base podem
compartilhar as camadas do sistema operacional e das bibliotecas.

**Não confundir.** Uma camada compartilhada não significa que duas
aplicações compartilhem o mesmo processo ou contêiner. Também não
significa que uma vulnerabilidade em uma camada seja automaticamente
corrigida ao alterar apenas a camada superior.

### Dockerfile / Containerfile

**Definição.** Arquivo declarativo com instruções para construir uma
imagem, como escolher imagem-base, copiar arquivos, instalar
dependências e definir o comando de inicialização.

**Exemplo.** Um Containerfile usa uma imagem-base mínima, copia um
binário compilado e define um usuário não-root.

**Não confundir.** Dockerfile/Containerfile descreve a construção; a
imagem é o resultado do build. O arquivo de construção também não
garante, por si só, que a imagem final seja segura.

### Imagem-base

**Definição.** Imagem utilizada como ponto de partida para construir
outra imagem.

**Exemplo.** Uma imagem de aplicação é construída sobre uma imagem-base
mínima mantida por um fornecedor confiável.

**Não confundir.** Uma imagem-base popular não é automaticamente segura.
É necessário avaliar procedência, atualizações, vulnerabilidades,
assinatura, configuração e ciclo de suporte.

### Imagens mínimas e redução da superfície de ataque

**Definição.** Imagens mínimas incluem apenas os componentes necessários
à execução da aplicação, reduzindo dependências, pacotes e ferramentas
potencialmente vulneráveis ou exploráveis.

**Exemplo.** Uma aplicação Go compilada é empacotada em uma imagem final
enxuta, sem compilador, gerenciador de pacotes ou shell desnecessários.

**Não confundir.** Imagem menor não é sinônimo de imagem segura. Uma
imagem mínima ainda pode conter um binário vulnerável, uma configuração
insegura ou dependências comprometidas.

### Build multi-stage

**Definição.** Técnica de construção que utiliza múltiplas etapas,
permitindo separar ferramentas de compilação dos artefatos necessários
em tempo de execução.

**Exemplo.** O código é compilado em uma etapa com compilador e
ferramentas; somente o binário final é copiado para a imagem de
execução.

**Não confundir.** Multi-stage reduz o conteúdo da imagem final, mas não
substitui análise de vulnerabilidades nem verificação da procedência dos
artefatos.

### Digest e tag

**Definição.** Tag é um nome legível associado a uma referência de
imagem, enquanto digest identifica o conteúdo por um resumo
criptográfico, normalmente baseado em SHA-256.

**Exemplo.** Implantar `app@sha256:...` fixa a referência ao conteúdo
identificado pelo digest, ao passo que `app:latest` pode apontar para
conteúdos diferentes ao longo do tempo.

**Não confundir.** - **Tag × digest:** tags são referências mutáveis em
muitos registros; digest identifica conteúdo específico. - **`latest` ×
versão mais recente:** `latest` é apenas uma tag convencional, não uma
garantia de que o conteúdo seja o mais atual ou seguro. - **Digest ×
assinatura:** digest identifica conteúdo; assinatura atesta uma relação
de confiança entre uma identidade e aquele conteúdo, conforme o esquema
utilizado.

## 4.7.2. Segurança da cadeia de fornecimento de imagens

### Proveniência (provenance)

**Definição.** Proveniência descreve de onde veio um artefato e como foi
produzido, incluindo informações sobre código-fonte, processo de build,
ferramentas e parâmetros relevantes.

**Exemplo.** Um atestado de proveniência registra que uma imagem foi
construída a partir de um commit específico, por um pipeline autorizado
e com determinada configuração de build.

**Não confundir.** Proveniência não é sinônimo de assinatura. A
proveniência descreve o processo e a origem; uma assinatura permite
verificar a integridade e a autenticidade do atestado ou artefato,
conforme a chave e a identidade confiáveis.

### Assinatura de imagens

**Definição.** Assinatura criptográfica permite verificar que uma imagem
ou artefato corresponde ao conteúdo assinado e que a assinatura foi
produzida por uma identidade associada a uma chave confiável.

**Exemplo.** O pipeline assina a imagem publicada; uma política de
admissão rejeita imagens sem assinatura válida de uma identidade
aprovada.

**Não confundir.** Assinatura não demonstra ausência de vulnerabilidades
nem que o software é benigno. Demonstra, dentro das premissas do sistema
de confiança, integridade e autoria/identidade do assinante.

### Verificação de assinatura

**Definição.** Processo de validar a assinatura, a identidade do
signatário, a cadeia de confiança e, quando aplicável, os atributos e
políticas exigidos.

**Exemplo.** Antes da implantação, o cluster verifica se a imagem foi
assinada pelo pipeline de produção autorizado e se a assinatura
corresponde ao digest implantado.

**Não confundir.** Verificar uma assinatura não é o mesmo que escanear
vulnerabilidades. São controles complementares.

### Software Bill of Materials (SBOM)

**Definição.** SBOM é um inventário formal dos componentes de software
presentes em um artefato, incluindo bibliotecas e dependências, em um
formato estruturado.

**Exemplo.** O SBOM de uma imagem lista as versões das bibliotecas
incluídas, permitindo identificar se uma dependência está afetada por
uma vulnerabilidade divulgada.

**Não confundir.** SBOM não é um relatório de vulnerabilidades. Ele
descreve componentes; um scanner correlaciona componentes e versões com
bases de vulnerabilidades. Um SBOM também não prova que todos os
componentes foram identificados corretamente.

### Scanning de imagens

**Definição.** Análise automatizada de imagens e seus componentes para
identificar vulnerabilidades conhecidas, configurações arriscadas,
malware ou outros indicadores, conforme a capacidade da ferramenta.

**Exemplo.** O pipeline identifica uma biblioteca com vulnerabilidade
crítica na imagem e bloqueia a promoção para produção até que a
dependência seja atualizada ou uma exceção formal seja aprovada.

**Não confundir.** - **Scanning × assinatura:** scanning busca
problemas; assinatura verifica integridade/autenticidade. - **Scanning ×
SBOM:** SBOM inventaria componentes; scanning avalia riscos detectáveis
nesses componentes. - **Resultado sem achados × imagem segura:**
ausência de achados pode decorrer de limitações de cobertura, base
desatualizada ou vulnerabilidade ainda desconhecida.

### Imagem assinada, imagem confiável e imagem segura

**Definição.** São propriedades distintas. Uma imagem assinada tem uma
assinatura verificável; uma imagem confiável atende a uma política de
procedência e identidade; uma imagem segura deve também apresentar
configuração e conteúdo compatíveis com os requisitos de segurança.

**Exemplo.** Uma imagem pode ser assinada por um pipeline legítimo, mas
conter uma dependência vulnerável. A assinatura é válida, mas a imagem
ainda pode ser inadequada para produção.

**Não confundir.** Autenticidade não implica ausência de
vulnerabilidades; procedência conhecida não implica configuração segura.

## 4.7.3. Registros de contêineres

### Registro (container registry)

**Definição.** Serviço que armazena, organiza e distribui imagens de
contêineres, frequentemente com controle de acesso, namespaces/projetos,
tags, metadados e integração com ferramentas de build e implantação.

**Exemplo.** Um pipeline publica a imagem
`registry.exemplo.com/equipe/api@sha256:...` e o cluster a baixa para
executar a aplicação.

**Não confundir.** Registro não é runtime: o registro distribui imagens;
o runtime executa contêineres a partir delas.

### Registro público × privado

**Definição.** Registro público permite acesso amplo às imagens
publicadas; registro privado restringe o acesso por autenticação e
autorização.

**Exemplo.** Uma empresa mantém imagens internas em registro privado e
disponibiliza apenas imagens aprovadas às equipes autorizadas.

**Não confundir.** Privado não significa automaticamente seguro.
Credenciais fracas, permissões excessivas, imagens vulneráveis ou falta
de controle de integridade podem comprometer um registro privado.

### Controle de acesso ao registro

**Definição.** Mecanismos de autenticação e autorização limitam quem
pode consultar, baixar, publicar, alterar ou excluir imagens.

**Exemplo.** Desenvolvedores podem publicar imagens em um repositório de
desenvolvimento, mas somente o pipeline de release pode publicar no
repositório de produção.

**Não confundir.** Autenticação verifica a identidade; autorização
define as operações permitidas. Acesso de leitura (*pull*) e de escrita
(*push*) devem ser separados.

### Proteção do registro

**Definição.** Conjunto de medidas para proteger disponibilidade,
confidencialidade e integridade do serviço e dos artefatos armazenados.

**Exemplo.** Habilitar TLS, exigir autenticação forte, limitar
permissões, registrar operações, aplicar retenção e backup, escanear
imagens e restringir a publicação a identidades de pipeline autorizadas.

**Não confundir.** TLS protege a comunicação; não garante que a imagem
armazenada seja segura. Controle de acesso não substitui assinatura e
verificação de conteúdo.

------------------------------------------------------------------------

# 4.8. Vulnerabilidades e segredos em contêineres

## 4.8.1. Gestão de vulnerabilidades

### Gestão de vulnerabilidades em contêineres

**Definição.** Processo contínuo de identificar, avaliar, priorizar,
corrigir e acompanhar vulnerabilidades presentes em imagens,
dependências, hosts, runtimes, componentes Kubernetes e aplicações em
execução.

**Exemplo.** Uma organização inventaria as imagens em uso, correlaciona
seus componentes com avisos de segurança, prioriza uma falha explorável
em um serviço exposto e reconstrói e reimplanta a imagem corrigida.

**Não confundir.** Gestão de vulnerabilidades não é uma execução isolada
de scanner. Inclui inventário, avaliação de contexto, priorização,
tratamento, verificação e monitoramento.

### CVE

**Definição.** CVE (*Common Vulnerabilities and Exposures*) é um
identificador padronizado atribuído a uma vulnerabilidade de segurança
divulgada publicamente.

**Exemplo.** Um relatório de scanner associa uma biblioteca presente na
imagem a um identificador CVE específico.

**Não confundir.** CVE é um identificador/registro, não uma pontuação de
gravidade nem uma ferramenta de correção.

### CVSS

**Definição.** CVSS (*Common Vulnerability Scoring System*) é um sistema
de pontuação da severidade técnica de vulnerabilidades, considerando
métricas como vetor de ataque, complexidade, privilégios necessários e
impacto.

**Exemplo.** Uma vulnerabilidade com vetor de ataque remoto e alto
impacto pode receber pontuação CVSS elevada.

**Não confundir.** CVSS não é, isoladamente, uma medida completa do
risco organizacional. Exposição real, existência de exploit, criticidade
do ativo, controles compensatórios e impacto no negócio também
influenciam a prioridade.

### EPSS

**Definição.** EPSS (*Exploit Prediction Scoring System*) estima a
probabilidade de uma vulnerabilidade ser explorada na prática em
determinado horizonte temporal, com base em dados e modelos
estatísticos.

**Exemplo.** Entre duas vulnerabilidades de severidade técnica
semelhante, a equipe prioriza aquela com maior probabilidade estimada de
exploração e presente em um serviço exposto.

**Não confundir.** EPSS estima probabilidade de exploração; CVSS
expressa severidade técnica. Nenhum dos dois, isoladamente, determina
todo o risco contextual.

### Priorização contextual

**Definição.** Avaliação que combina severidade técnica, probabilidade
de exploração, exposição, criticidade do ativo, existência de mitigação
e impacto potencial para definir a ordem de tratamento.

**Exemplo.** Uma vulnerabilidade crítica em uma ferramenta presente
apenas na etapa de build pode receber tratamento diferente de uma
vulnerabilidade de gravidade menor em uma API pública com dados
sensíveis.

**Não confundir.** A maior pontuação CVSS nem sempre corresponde à maior
prioridade operacional. A decisão deve considerar o contexto e ser
documentada.

### Vulnerabilidade na imagem × vulnerabilidade em execução

**Definição.** Uma vulnerabilidade pode estar presente em um componente
da imagem sem que a funcionalidade vulnerável seja utilizada em
execução; por outro lado, uma falha de configuração ou comportamento
pode surgir apenas no ambiente operacional.

**Exemplo.** Um scanner encontra uma biblioteca vulnerável na imagem,
mas a aplicação não utiliza o módulo afetado. Ainda assim, a exposição
deve ser analisada; não se deve presumir risco zero.

**Não confundir.** Não utilização aparente não equivale a ausência de
vulnerabilidade. Da mesma forma, uma imagem sem CVEs conhecidos pode ser
implantada com permissões excessivas ou expor uma aplicação vulnerável.

### Correção, mitigação e aceitação de risco

**Definição.** - **Correção:** eliminar a causa, por exemplo, atualizar
uma dependência para versão corrigida. - **Mitigação:** reduzir a
probabilidade ou o impacto sem necessariamente eliminar a
vulnerabilidade. - **Aceitação:** decisão formal de conviver
temporariamente ou de forma justificada com o risco residual.

**Exemplo.** Atualizar uma biblioteca é correção; restringir
temporariamente o acesso à função vulnerável é mitigação; aprovar uma
exceção com prazo e responsável é aceitação.

**Não confundir.** Aceitar risco não corrige a vulnerabilidade. Uma
exceção deve ter justificativa, responsável, prazo, controles
compensatórios e revisão.

### Reconstrução de imagem (rebuild)

**Definição.** Processo de gerar novamente uma imagem a partir de
código, dependências e instruções de build atualizados, incorporando
correções e atualizações de segurança.

**Exemplo.** Após atualizar a imagem-base e uma biblioteca, o pipeline
reconstrói, testa, escaneia, assina e publica uma nova imagem.

**Não confundir.** Reiniciar um contêiner não atualiza a imagem. A
correção normalmente exige produzir e implantar uma imagem atualizada,
salvo mecanismos específicos de atualização do conteúdo externo.

## 4.8.2. Gestão de segredos

### Segredo (secret)

**Definição.** Informação cujo acesso deve ser restrito porque permite
autenticação, autorização ou acesso a recursos protegidos. Inclui
senhas, tokens, chaves privadas, certificados e credenciais de banco de
dados.

**Exemplo.** Uma aplicação utiliza uma credencial para conectar-se a um
banco de dados; essa credencial deve ser fornecida por um mecanismo
controlado de gestão de segredos.

**Não confundir.** Nem toda configuração é segredo. Endereço de serviço
e nome de ambiente geralmente são configurações; senha, token e chave
privada são segredos.

### Gestão de segredos (secrets management)

**Definição.** Ciclo de vida de criação, armazenamento, distribuição,
acesso, rotação, revogação e auditoria de segredos.

**Exemplo.** Um serviço de gestão de segredos fornece uma credencial de
curta duração à aplicação e registra qual identidade a solicitou.

**Não confundir.** Gestão de segredos não é apenas armazenar uma senha
em um objeto Secret. É necessário controlar acesso, ciclo de vida,
exposição e revogação.

### Segredos em variáveis de ambiente

**Definição.** Forma de disponibilizar segredos a processos por
variáveis de ambiente.

**Exemplo.** O processo recebe uma variável `DB_PASSWORD` ao iniciar.

**Não confundir.** Variáveis de ambiente não são necessariamente
secretas. Podem ser expostas por dumps, diagnósticos, logs, ferramentas
de inspeção ou processos com privilégios suficientes. A escolha entre
variável e arquivo deve considerar o modelo de ameaça e as
características da aplicação.

### Segredos montados como arquivos

**Definição.** Forma de disponibilizar segredos em arquivos montados no
contêiner, em vez de inseri-los diretamente na configuração textual do
processo.

**Exemplo.** Um certificado e sua chave privada são montados em um
diretório acessível somente ao usuário da aplicação.

**Não confundir.** Montar como arquivo não garante proteção por si só.
Permissões, escopo de montagem, armazenamento subjacente, cópias,
backups e acesso ao host também importam.

### Criptografia em repouso e em trânsito

**Definição.** - **Em repouso:** protege dados armazenados em disco,
banco de dados, etcd, backups ou volumes. - **Em trânsito:** protege
dados durante a comunicação entre componentes, normalmente por TLS.

**Exemplo.** Um cluster usa criptografia de Secrets no armazenamento do
etcd e TLS para a comunicação entre a aplicação e o serviço externo.

**Não confundir.** Base64 não é criptografia. TLS não protege um segredo
depois que ele é entregue a um processo comprometido. Criptografia em
repouso não impede que identidades autorizadas leiam o dado em texto
claro.

### Rotação de segredos

**Definição.** Substituição periódica ou orientada a eventos de
credenciais e chaves por novos valores, invalidando os antigos de acordo
com um procedimento controlado.

**Exemplo.** Após suspeita de vazamento, uma chave de API é revogada e
uma nova credencial é emitida e distribuída aos serviços autorizados.

**Não confundir.** Rotação não é simplesmente alterar o valor em um
arquivo. É necessário coordenar consumidores, validade, revogação,
propagação e eventual período de transição.

### Segredos de curta duração e credenciais dinâmicas

**Definição.** Credenciais emitidas com validade limitada,
frequentemente sob demanda e vinculadas a uma identidade ou política.

**Exemplo.** Um serviço recebe credenciais temporárias para acessar um
banco de dados, que expiram automaticamente após um intervalo definido.

**Não confundir.** Credencial temporária reduz a janela de exposição,
mas não elimina a necessidade de autenticação, autorização, auditoria e
proteção do processo que a utiliza.

### Workload Identity

**Definição.** Mecanismo pelo qual uma carga de trabalho obtém uma
identidade verificável para acessar serviços, evitando credenciais
estáticas embutidas na imagem ou no código.

**Exemplo.** Um Pod recebe uma identidade federada e a utiliza para
solicitar acesso a um serviço de nuvem, dentro de uma política restrita.

**Não confundir.** Workload Identity é uma forma de
identidade/autenticação de workloads; não é sinônimo de Secret. Pode
reduzir a necessidade de armazenar credenciais estáticas.

### Vazamento de segredos

**Definição.** Exposição não autorizada de credenciais ou material
criptográfico, por exemplo em código-fonte, logs, imagens, variáveis,
artefatos de build ou repositórios.

**Exemplo.** Uma chave privada é copiada durante o build para uma camada
da imagem. Mesmo que seja removida em uma camada posterior, pode
continuar recuperável nas camadas anteriores.

**Não confundir.** Excluir o arquivo no estágio final do Dockerfile não
garante sua remoção das camadas anteriores. A prática correta é não
inserir segredos no contexto ou nas camadas da imagem; utilizar
mecanismos próprios de fornecimento seguro durante o build e em runtime.

------------------------------------------------------------------------

# 4.9. Isolamento e políticas de rede

## 4.9.1. Isolamento de cargas de trabalho

### Isolamento de workloads

**Definição.** Conjunto de mecanismos que restringe a interação entre
cargas de trabalho e entre workloads e recursos do host, reduzindo
movimento lateral e impacto de comprometimento.

**Exemplo.** Uma aplicação de pagamentos é executada em nós dedicados,
com identidade própria, permissões limitadas e comunicação restrita ao
banco de dados e aos serviços necessários.

**Não confundir.** Isolamento não é apenas separação lógica por
namespace. Pode exigir controles de processo, identidade, rede,
armazenamento, host e infraestrutura.

### Isolamento por namespace Kubernetes

**Definição.** Namespaces Kubernetes agrupam recursos da API e oferecem
uma fronteira administrativa e de organização. Podem ser combinados com
RBAC, quotas e políticas de rede.

**Exemplo.** Recursos de desenvolvimento e produção ficam em namespaces
distintos, com permissões e políticas específicas.

**Não confundir.** Namespace, sozinho, não é uma fronteira forte de
segurança. Pods em namespaces diferentes podem comunicar-se pela rede se
não houver políticas que restrinjam o tráfego, e permissões
administrativas podem atravessar namespaces.

### Isolamento por nó

**Definição.** Separação de workloads em nós diferentes, usando
mecanismos como node selectors, affinity/anti-affinity, taints e
tolerations.

**Exemplo.** Workloads que processam dados sensíveis são agendados em um
pool de nós dedicado, com acesso administrativo restrito.

**Não confundir.** Agendar em nós distintos não garante isolamento
completo se houver plano de controle, rede, credenciais, armazenamento
ou administração compartilhados.

### Afinidade e anti-afinidade

**Definição.** Regras de agendamento que expressam preferência ou
exigência de posicionamento de Pods em relação a nós ou outros Pods.

**Exemplo.** Anti-afinidade distribui réplicas de uma aplicação entre
nós diferentes para reduzir falhas correlacionadas.

**Não confundir.** Afinidade/anti-afinidade controla posicionamento; não
é uma política de firewall nem um mecanismo de autorização.

### Taints e tolerations

**Definição.** Taints aplicados a nós desencorajam ou impedem o
agendamento de Pods; tolerations permitem que Pods sejam agendados em
nós com taints correspondentes.

**Exemplo.** Nós reservados a workloads de segurança recebem um taint, e
apenas Pods autorizados com toleration adequada podem ser agendados
neles.

**Não confundir.** Toleration não obriga um Pod a ser alocado no nó. Ela
apenas remove a restrição correspondente; regras de seleção e capacidade
continuam relevantes.

### RuntimeClass e runtimes isolados

**Definição.** RuntimeClass permite selecionar uma configuração de
runtime para Pods. Pode ser utilizada para escolher runtimes com
diferentes características de isolamento, como ambientes baseados em
sandbox.

**Exemplo.** Uma carga de trabalho de maior risco é executada por meio
de um runtime sandboxed compatível, adicionando uma camada de isolamento
entre o workload e o kernel do host.

**Não confundir.** RuntimeClass não é, por si só, um runtime nem uma
garantia de isolamento. O runtime subjacente precisa estar instalado e
corretamente configurado.

### Sandboxing de contêineres

**Definição.** Uso de mecanismos adicionais para separar workloads do
kernel e dos recursos do host, por exemplo, por meio de máquinas
virtuais leves ou camadas de interceptação.

**Exemplo.** Um workload que executa código não confiável utiliza um
runtime baseado em sandbox para reduzir o impacto de uma falha no
isolamento convencional.

**Não confundir.** Sandbox não significa invulnerabilidade. A segurança
depende da implementação, configuração, atualização e superfície de
ataque do mecanismo.

## 4.9.2. Políticas de rede

### NetworkPolicy

**Definição.** NetworkPolicy é um recurso da API Kubernetes que
especifica regras de tráfego permitido para grupos de Pods, controlando
ingress (entrada) e/ou egress (saída), conforme o suporte do plugin de
rede (CNI).

**Exemplo.** Uma política permite que Pods de frontend acessem Pods de
backend na porta 8443, mas bloqueia tráfego de outros Pods não
autorizados.

**Não confundir.** - **NetworkPolicy × firewall tradicional:**
NetworkPolicy expressa regras associadas a Pods e namespaces na API
Kubernetes; a implementação efetiva depende do CNI. Não é
necessariamente um firewall de borda. - **NetworkPolicy × RBAC:**
NetworkPolicy controla tráfego de rede; RBAC controla operações na API
Kubernetes. - **NetworkPolicy × Service:** Service fornece descoberta e
balanceamento de acesso; NetworkPolicy define quais comunicações são
permitidas.

### Ingress e egress

**Definição.** - **Ingress:** tráfego que entra no conjunto de Pods
selecionado pela política. - **Egress:** tráfego que sai desse conjunto
de Pods.

**Exemplo.** Uma política permite ingress do namespace `frontend` para a
aplicação egress da aplicação somente para o banco de dados e um serviço
de DNS autorizado.

**Não confundir.** Ingress/egress são direções relativas ao Pod ou grupo
selecionado, não necessariamente à entrada e saída da rede corporativa.

### Política default-deny

**Definição.** Estratégia em que o tráfego é negado por padrão e apenas
comunicações explicitamente autorizadas são permitidas.

**Exemplo.** Uma NetworkPolicy seleciona todos os Pods de um namespace e
estabelece isolamento de ingress; políticas adicionais liberam apenas os
fluxos necessários.

**Não confundir.** Criar uma política que seleciona Pods e especifica
ingress não significa automaticamente bloquear egress. As direções
precisam ser tratadas explicitamente. Além disso, o comportamento
depende do suporte do CNI.

### Seletores de Pods e namespaces

**Definição.** NetworkPolicies selecionam os Pods aos quais se aplicam e
podem definir pares de tráfego por seletores de Pods, namespaces ou
blocos CIDR, conforme a especificação.

**Exemplo.** Uma regra permite tráfego apenas de Pods com
`role=frontend` localizados em um namespace identificado por uma label
específica.

**Não confundir.** Seletores são baseados em labels, não em nomes de Pod
fixos. Labels mal administradas podem permitir que um workload não
autorizado seja incluído em uma regra.

### CNI (Container Network Interface)

**Definição.** CNI é uma especificação e um ecossistema de plugins para
configurar conectividade de rede de contêineres. Em Kubernetes, o plugin
de rede fornece conectividade entre Pods e pode implementar políticas de
rede.

**Exemplo.** Um plugin CNI configura interfaces e rotas para Pods e
aplica as regras de NetworkPolicy.

**Não confundir.** Kubernetes define o recurso NetworkPolicy, mas a
aplicação das políticas depende de uma implementação de rede compatível.
Nem todo plugin CNI oferece suporte completo a NetworkPolicy.

### Service, ClusterIP e exposição de serviços

**Definição.** Service é uma abstração de rede que fornece um endereço e
uma forma estável de alcançar um conjunto de Pods. `ClusterIP` é o tipo
padrão, acessível dentro do cluster.

**Exemplo.** Um Service `backend` distribui conexões internas para Pods
que correspondem ao seu seletor.

**Não confundir.** Service não é uma política de autorização nem garante
que qualquer origem possa comunicar-se com os Pods. A permissão de
tráfego é tratada por controles de rede e aplicação.

### Ingress e Ingress Controller

**Definição.** Ingress é um recurso Kubernetes que descreve regras para
expor serviços HTTP/HTTPS externamente. Um Ingress Controller observa
esses recursos e implementa o roteamento.

**Exemplo.** Uma regra encaminha `api.exemplo.com` para um Service
interno na porta 443.

**Não confundir.** O recurso Ingress, isoladamente, não implementa o
tráfego: é necessário um controlador. Ingress também não é sinônimo de
NetworkPolicy; um define exposição/roteamento HTTP(S), o outro restringe
tráfego entre endpoints.

### Service mesh

**Definição.** Service mesh é uma camada de infraestrutura para
gerenciar comunicação entre serviços, frequentemente oferecendo
identidade de workload, criptografia mútua, políticas, telemetria e
controle de tráfego por proxies ou mecanismos integrados.

**Exemplo.** Um mesh exige mTLS entre serviços e permite que apenas a
identidade `frontend` invoque a API `backend`.

**Não confundir.** Service mesh não substitui automaticamente
NetworkPolicy. mTLS protege e autentica comunicação na camada de
transporte/aplicação; NetworkPolicy controla conectividade de rede em
nível suportado pelo CNI. Podem ser usados em conjunto.

### mTLS

**Definição.** TLS mútuo é uma modalidade em que cliente e servidor
apresentam certificados e autenticam-se mutuamente durante o
estabelecimento da conexão.

**Exemplo.** Dois microsserviços verificam os certificados um do outro
antes de trocar dados.

**Não confundir.** TLS convencional pode autenticar apenas o servidor;
mTLS autentica ambos os lados. mTLS não substitui autorização: após
autenticar a identidade, ainda é necessário decidir quais operações ela
pode realizar.

------------------------------------------------------------------------

# 4.10. Pipelines de integração e entrega contínuas

## 4.10.1. Conceitos fundamentais

### CI (Continuous Integration)

**Definição.** Integração contínua é a prática de integrar
frequentemente alterações de código em um repositório compartilhado e
executar verificações automatizadas, como build e testes.

**Exemplo.** A cada pull request, o pipeline compila a aplicação,
executa testes unitários, análise estática e verificação de
dependências.

**Não confundir.** CI não significa implantação automática em produção.
Seu foco é integrar e validar alterações com frequência.

### CD: Continuous Delivery

**Definição.** Entrega contínua é a prática de manter o software em
estado potencialmente implantável, automatizando build, testes e
preparação da release, mas normalmente preservando uma decisão ou
aprovação para implantação em produção.

**Exemplo.** Após passar pelos testes, uma imagem é publicada e fica
pronta para produção, aguardando aprovação de mudança.

**Não confundir.** Continuous Delivery não exige que toda alteração seja
implantada automaticamente em produção.

### CD: Continuous Deployment

**Definição.** Implantação contínua é a prática de promover
automaticamente para produção as alterações que passam por todas as
verificações e critérios estabelecidos.

**Exemplo.** Uma alteração aprovada pelo pipeline e por todas as
verificações automatizadas é implantada em produção sem uma aprovação
manual final.

**Não confundir.** Continuous Deployment é mais automatizado que
Continuous Delivery. A sigla CD pode designar ambos; o contexto deve
deixar claro qual significado está sendo usado.

### Pipeline CI/CD

**Definição.** Sequência automatizada de etapas que transforma
alterações de código em artefatos testados e, conforme a estratégia,
implantados em ambientes.

**Exemplo.** O pipeline executa checkout, build, testes, SAST, análise
de dependências, geração de SBOM, scanning de imagem, assinatura,
publicação e implantação.

**Não confundir.** Pipeline não é apenas a ferramenta (por exemplo,
Jenkins ou GitLab CI). É o processo automatizado e suas etapas, regras,
identidades, artefatos e aprovações.

## 4.10.2. Segurança do pipeline e do processo de build

### DevSecOps

**Definição.** Abordagem que integra práticas de segurança ao ciclo de
desenvolvimento, entrega e operação, com responsabilidade compartilhada
e automação proporcional ao risco.

**Exemplo.** Verificações de segurança são executadas durante pull
requests e builds, enquanto políticas de implantação e monitoramento
continuam atuando após o release.

**Não confundir.** DevSecOps não é um produto ou uma ferramenta
específica, nem significa transferir toda a responsabilidade para uma
equipe de segurança. É uma abordagem organizacional e técnica.

### Shift-left security

**Definição.** Prática de antecipar verificações de segurança para
etapas iniciais do ciclo de desenvolvimento, reduzindo o custo e o tempo
de correção.

**Exemplo.** Uma análise de dependências identifica uma biblioteca
vulnerável durante o pull request, antes da construção da imagem de
produção.

**Não confundir.** Shift-left não significa que a segurança termina no
desenvolvimento. Monitoramento e controles em produção continuam
necessários.

### SAST

**Definição.** Teste estático de segurança de aplicações analisa
código-fonte ou artefatos sem executar a aplicação, buscando padrões
associados a vulnerabilidades.

**Exemplo.** Uma ferramenta identifica uma possível injeção SQL em uma
função que concatena entrada do usuário em uma consulta.

**Não confundir.** SAST analisa estaticamente o código; DAST testa a
aplicação em execução; SCA analisa componentes e dependências de
terceiros.

### DAST

**Definição.** Teste dinâmico de segurança de aplicações examina uma
aplicação em execução, enviando requisições e observando respostas e
comportamentos.

**Exemplo.** Um scanner testa uma API em ambiente de homologação para
identificar falhas de autenticação ou injeção.

**Não confundir.** DAST precisa de uma aplicação executável e
normalmente não tem a mesma visibilidade do código interno que o SAST.

### SCA (Software Composition Analysis)

**Definição.** Análise de composição de software identifica bibliotecas
e dependências de terceiros, suas versões, licenças e vulnerabilidades
conhecidas.

**Exemplo.** O pipeline identifica que uma dependência transitiva
introduziu uma biblioteca afetada por uma CVE.

**Não confundir.** SCA não é sinônimo de SAST: SCA foca componentes e
dependências; SAST foca padrões de segurança no código ou artefato
analisado.

### IaC scanning

**Definição.** Análise de segurança de Infrastructure as Code verifica
arquivos declarativos de infraestrutura e configuração, buscando
configurações inseguras antes da implantação.

**Exemplo.** Um scanner identifica que um manifesto Kubernetes define um
contêiner privilegiado ou um serviço exposto indevidamente.

**Não confundir.** IaC scanning avalia arquivos declarativos; não
garante que o ambiente implantado permaneça igual ao arquivo nem detecta
todos os desvios em runtime.

### Secret scanning

**Definição.** Verificação automatizada de código, histórico de
repositório e artefatos para detectar possíveis credenciais ou segredos
expostos.

**Exemplo.** Um commit que contém uma chave de API é bloqueado antes de
ser integrado à branch principal.

**Não confundir.** Detectar um segredo não basta: se ele já foi
publicado, deve ser considerado potencialmente comprometido e
revogado/rotacionado. Apagar o commit mais recente não garante remoção
do histórico ou de clones.

### Proteção de credenciais do pipeline

**Definição.** Controles que protegem tokens, chaves e identidades
usados por jobs de CI/CD, limitando escopo, duração, exposição e
permissões.

**Exemplo.** Um job de teste recebe credencial somente de leitura,
enquanto apenas o job de release pode publicar imagens no registro de
produção.

**Não confundir.** Um pipeline confiável não deve receber
automaticamente credenciais de produção em todos os estágios. Separação
de ambientes e privilégios é essencial.

### Isolamento de runners e agentes

**Definição.** Runners/agentes executam os jobs do pipeline e devem ser
isolados para impedir que código não confiável acesse credenciais,
arquivos ou processos de outros jobs.

**Exemplo.** Jobs de pull requests externos executam em runners efêmeros
sem credenciais de produção.

**Não confundir.** Um runner efêmero reduz persistência entre execuções,
mas não impede exfiltração de segredos disponíveis durante o job nem
elimina vulnerabilidades do próprio runner.

### Build reproduzível

**Definição.** Build reproduzível é aquele em que, dadas as mesmas
entradas e condições especificadas, o processo produz artefatos
idênticos ou verificavelmente equivalentes, conforme o nível de
reprodutibilidade pretendido.

**Exemplo.** Um projeto fixa versões de dependências, ferramentas e
parâmetros para permitir que terceiros reproduzam o artefato publicado.

**Não confundir.** Build reproduzível não prova que o código é seguro.
Ajuda a verificar consistência e detectar divergências entre artefatos,
mas depende da integridade das entradas e do processo.

### Supply chain security

**Definição.** Segurança da cadeia de fornecimento de software protege
código-fonte, dependências, ferramentas, processos de build, artefatos,
registros e mecanismos de distribuição contra adulteração,
comprometimento ou uso indevido.

**Exemplo.** Uma organização exige dependências verificadas, pipeline
protegido, SBOM, proveniência assinada e validação da imagem antes da
implantação.

**Não confundir.** A cadeia de fornecimento não termina quando o código
é compilado. Inclui ferramentas, identidades, artefatos intermediários,
registros e implantação.

## 4.10.3. Controles de segurança ao longo do pipeline

### Gate de segurança

**Definição.** Critério automatizado ou manual que determina se um
artefato ou alteração pode avançar para a próxima etapa do pipeline.

**Exemplo.** O pipeline bloqueia a publicação quando encontra
vulnerabilidade crítica sem exceção aprovada.

**Não confundir.** Um gate não corrige o problema; impede a progressão
até que o critério seja atendido ou uma exceção seja formalmente
autorizada.

### Assinatura e atestação de artefatos

**Definição.** A assinatura protege a integridade e associa o artefato a
uma identidade; atestados registram afirmações verificáveis sobre
propriedades ou etapas do processo, como proveniência e resultados de
testes.

**Exemplo.** O pipeline publica uma imagem, assina seu digest e anexa um
atestado indicando que testes e verificações obrigatórias foram
concluídos.

**Não confundir.** Assinatura e atestado não substituem a avaliação da
política: o consumidor deve verificar identidade, integridade, conteúdo
e requisitos de confiança.

### Separação de funções (SoD)

**Definição.** Separação de funções distribui atividades críticas entre
identidades ou papéis diferentes, reduzindo a possibilidade de uma única
pessoa ou conta executar todo o ciclo sem supervisão.

**Exemplo.** Um desenvolvedor pode propor uma alteração, mas a aprovação
de release e a administração de credenciais de produção são atribuídas a
papéis separados.

**Não confundir.** Separação de funções não é apenas ter várias pessoas
no projeto. As permissões e etapas precisam impedir combinações
incompatíveis de responsabilidades.

### Aprovação manual

**Definição.** Ponto de controle no qual uma pessoa autorizada aprova a
progressão de uma alteração ou artefato.

**Exemplo.** A implantação em produção exige aprovação de um responsável
após a conclusão dos testes automatizados.

**Não confundir.** Aprovação manual não garante segurança se o aprovador
não dispõe de evidências adequadas ou se a aprovação puder ser
contornada.

### Proteção de branches e revisão de código

**Definição.** Controles do repositório que exigem revisão, status
checks, assinaturas ou outras condições antes de aceitar alterações em
branches protegidas.

**Exemplo.** A branch principal exige duas aprovações, testes verdes e
bloqueio de force push.

**Não confundir.** Revisão de código é um controle importante, mas não
substitui análise automatizada, proteção de credenciais ou segurança do
ambiente de build.

### GitOps

**Definição.** Abordagem operacional em que o estado desejado da
infraestrutura e das aplicações é declarado em repositórios Git, e
agentes sincronizam o ambiente com esse estado.

**Exemplo.** Uma alteração revisada em um repositório de manifests é
detectada por um controlador, que reconcilia o cluster com a
configuração declarada.

**Não confundir.** GitOps não é sinônimo de CI/CD, embora possa
integrar-se a pipelines. GitOps enfatiza estado declarativo,
versionamento e reconciliação; a construção e validação de artefatos
podem ocorrer em etapas separadas.

### Drift de configuração

**Definição.** Divergência entre o estado efetivo do ambiente e o estado
esperado ou declarado.

**Exemplo.** Alguém altera manualmente uma política de rede no cluster,
fazendo com que o ambiente deixe de corresponder aos manifests
versionados.

**Não confundir.** Drift não é necessariamente uma vulnerabilidade, mas
pode introduzir riscos e comprometer a reprodutibilidade. Ferramentas de
reconciliação e auditoria ajudam a detectá-lo e corrigi-lo.

### Rollback

**Definição.** Retorno a uma versão anterior de uma aplicação ou
configuração após uma implantação problemática.

**Exemplo.** Uma nova versão apresenta falha; o controlador reverte o
Deployment para a revisão anterior conhecida.

**Não confundir.** Rollback não equivale a correção da vulnerabilidade.
Reverter para uma versão antiga vulnerável pode restaurar
disponibilidade, mas reintroduzir riscos; a decisão precisa considerar
segurança e integridade.

------------------------------------------------------------------------

# 4.11. Monitoramento e proteção em tempo de execução

## 4.11.1. Monitoramento de ambientes

### Monitoramento

**Definição.** Coleta e análise contínua de dados sobre estado,
desempenho, disponibilidade e comportamento de workloads, nós, rede,
runtimes e componentes do cluster.

**Exemplo.** A equipe acompanha consumo de CPU e memória,
reinicializações de Pods, latência de serviços e falhas de autenticação.

**Não confundir.** Monitoramento não é necessariamente detecção de
ameaça. Métricas de desempenho podem revelar anomalias operacionais, mas
a detecção de ataques requer contexto, regras e/ou análise específica de
segurança.

### Logs

**Definição.** Registros de eventos discretos produzidos por aplicações,
sistemas operacionais, runtimes e componentes da plataforma.

**Exemplo.** Logs do API Server registram operações administrativas;
logs da aplicação registram falhas de autenticação e erros de
processamento.

**Não confundir.** Logs registram eventos; métricas representam medidas
agregadas ao longo do tempo; traces acompanham o percurso de uma
requisição entre componentes.

### Métricas

**Definição.** Medidas numéricas agregadas ou amostradas que descrevem o
comportamento de um sistema ao longo do tempo.

**Exemplo.** Uma métrica registra a taxa de requisições por segundo ou a
quantidade de reinicializações de contêineres.

**Não confundir.** Uma métrica de CPU elevada pode indicar sobrecarga,
vazamento de recursos ou atividade maliciosa, mas não identifica sozinha
a causa.

### Tracing distribuído

**Definição.** Técnica que acompanha uma requisição ou operação através
de múltiplos serviços, registrando spans e relações temporais.

**Exemplo.** Um trace mostra que uma requisição passou pelo gateway,
serviço de pedidos e banco de dados, com demora concentrada em uma
chamada específica.

**Não confundir.** Tracing é orientado ao percurso de operações; logs
são registros de eventos; métricas são séries de medidas agregadas.

### Observabilidade

**Definição.** Capacidade de inferir o estado interno de um sistema a
partir de seus sinais externos, tipicamente logs, métricas e traces,
associados a contexto e correlação.

**Exemplo.** A equipe correlaciona aumento de latência, erros nos logs e
traces lentos para localizar um serviço degradado.

**Não confundir.** Observabilidade é uma propriedade/capacidade do
sistema de operação e diagnóstico, não uma ferramenta específica nem
sinônimo de monitoramento de segurança.

### Telemetria de segurança

**Definição.** Dados coletados para compreender eventos relevantes à
segurança, como autenticações, chamadas à API, alterações de
configuração, conexões de rede, execução de processos e acesso a
arquivos.

**Exemplo.** Eventos de criação de Pods privilegiados, alterações de
RBAC e acessos incomuns ao etcd são encaminhados a uma plataforma
central de análise.

**Não confundir.** Telemetria não é automaticamente um alerta. Os dados
precisam ser normalizados, correlacionados e avaliados por regras ou
analistas.

### Auditoria do Kubernetes

**Definição.** Recurso que registra atividades realizadas por meio da
API Kubernetes, permitindo investigar quem realizou determinada
operação, quando, sobre qual recurso e com qual resultado, conforme a
política de auditoria configurada.

**Exemplo.** Um evento de auditoria permite identificar a identidade que
alterou um RoleBinding e ampliou permissões.

**Não confundir.** Auditoria da API não registra necessariamente todo o
comportamento interno de processos nos contêineres. Para isso, são
necessárias outras fontes de telemetria.

### Monitoramento de integridade

**Definição.** Verificação de alterações não esperadas em arquivos,
configurações, imagens, binários ou componentes críticos.

**Exemplo.** Um agente detecta alteração inesperada em um binário de
sistema dentro de um contêiner ou no nó.

**Não confundir.** Integridade não é disponibilidade. Um sistema pode
estar disponível, mas ter arquivos adulterados; também pode estar
íntegro e indisponível.

## 4.11.2. Detecção de ameaças

### Detecção de ameaças

**Definição.** Identificação de atividades que indiquem tentativa ou
ocorrência de comprometimento, abuso de privilégios, movimentação
lateral, exfiltração, persistência ou outras ações maliciosas.

**Exemplo.** Um alerta é gerado quando um contêiner que normalmente
executa apenas um servidor web inicia um shell e tenta acessar arquivos
sensíveis.

**Não confundir.** Detecção identifica sinais de ameaça; prevenção tenta
impedir que a ação ocorra; resposta contém e trata o incidente.

### Anomalia comportamental

**Definição.** Desvio em relação ao comportamento esperado de um
workload, usuário ou componente, identificado por regras, baselines ou
modelos analíticos.

**Exemplo.** Um serviço que normalmente comunica-se apenas com o banco
de dados começa a estabelecer conexões para destinos externos
desconhecidos.

**Não confundir.** Anomalia não é necessariamente ataque. Pode resultar
de mudança legítima, falha operacional ou alteração de carga; requer
contexto e investigação.

### Indicadores de comprometimento (IoCs)

**Definição.** Evidências observáveis associadas a possível
comprometimento, como hashes, domínios, endereços IP, nomes de arquivos
ou padrões de atividade.

**Exemplo.** Um hash de arquivo associado a malware é encontrado em um
contêiner.

**Não confundir.** IoC é um indicador, não prova isolada de que todo o
ambiente foi comprometido. Indicadores podem ser alterados ou
compartilhados por atividades legítimas.

### Indicadores de ataque (IoAs)

**Definição.** Evidências de comportamentos ou sequências de ações que
sugerem uma técnica de ataque, em vez de apenas identificar um artefato
conhecido.

**Exemplo.** Um processo de aplicação inicia um shell, enumera
credenciais e tenta estabelecer conexões incomuns.

**Não confundir.** IoC tende a apontar para artefatos ou evidências
observáveis; IoA enfatiza comportamento indicativo de atividade
maliciosa. A terminologia pode variar entre fornecedores.

### Detecção baseada em assinatura

**Definição.** Identificação de eventos que correspondem a padrões
previamente conhecidos, como hashes, regras, sequências ou assinaturas.

**Exemplo.** Uma regra detecta a execução de um binário cujo hash consta
em uma lista de malware conhecido.

**Não confundir.** Detecção por assinatura é eficiente para padrões
conhecidos, mas pode não identificar técnicas novas, variantes ou
comportamentos que não correspondam às regras existentes.

### Detecção baseada em comportamento

**Definição.** Identificação de ações suspeitas a partir do contexto e
do comportamento de processos, usuários, workloads ou comunicações.

**Exemplo.** Um sistema alerta quando um contêiner tenta montar um
diretório sensível do host ou executar ferramentas administrativas fora
do padrão esperado.

**Não confundir.** Detecção comportamental pode identificar atividade
sem depender de um hash conhecido, mas pode gerar falsos positivos e
exige contexto.

### Falso positivo e falso negativo

**Definição.** - **Falso positivo:** atividade legítima classificada
como ameaça. - **Falso negativo:** atividade maliciosa não detectada
pelo mecanismo.

**Exemplo.** Um job de manutenção autorizado é sinalizado como
comportamento suspeito (falso positivo); um processo malicioso que imita
o comportamento normal passa sem alerta (falso negativo).

**Não confundir.** Reduzir falsos positivos por meio de regras
excessivamente permissivas pode aumentar falsos negativos. A calibração
deve considerar o risco.

### SIEM

**Definição.** SIEM (*Security Information and Event Management*)
centraliza, normaliza, correlaciona e analisa eventos de segurança de
múltiplas fontes, oferecendo alertas, investigação e relatórios.

**Exemplo.** Logs do Kubernetes, registros do provedor de nuvem e
eventos de autenticação são correlacionados para detectar uma sequência
de ações suspeitas.

**Não confundir.** SIEM é voltado à gestão e correlação de eventos; não
é, por si só, um agente de proteção dentro do contêiner nem substitui
controles preventivos.

### EDR e CNAPP/CWPP

**Definição.** - **EDR (Endpoint Detection and Response):** monitora e
responde a ameaças em endpoints, incluindo hosts e, conforme o produto,
servidores e workloads. - **CWPP (Cloud Workload Protection Platform):**
categoria de soluções voltadas à proteção de workloads em ambientes de
nuvem, incluindo máquinas virtuais e contêineres. - **CNAPP
(Cloud-Native Application Protection Platform):** categoria mais ampla
que pode integrar gestão de postura, proteção de workloads, análise de
vulnerabilidades, permissões e segurança de aplicações cloud-native.

**Exemplo.** Uma plataforma monitora processos em nós Kubernetes,
identifica comportamento suspeito em contêineres e correlaciona o achado
com uma vulnerabilidade conhecida na imagem.

**Não confundir.** Os nomes e escopos comerciais variam entre
fornecedores. EDR, CWPP e CNAPP não são sinônimos exatos; é necessário
avaliar as capacidades efetivamente oferecidas.

## 4.11.3. Proteção em tempo de execução (runtime)

### Runtime security

**Definição.** Conjunto de controles que observam e restringem o
comportamento de workloads enquanto estão em execução, incluindo
processos, chamadas de sistema, arquivos, privilégios e conexões de
rede.

**Exemplo.** Uma política impede que um contêiner de aplicação execute
um shell ou altere arquivos de sistema durante a execução.

**Não confundir.** Segurança em runtime complementa controles de build e
implantação. Uma imagem aprovada pode apresentar comportamento malicioso
após explorar uma falha da aplicação.

### Detecção × prevenção em runtime

**Definição.** - **Detecção:** identifica e alerta sobre comportamento
suspeito. - **Prevenção/bloqueio:** impede ou interrompe a ação,
conforme a capacidade e a política do mecanismo.

**Exemplo.** Um agente primeiro registra uma tentativa de executar um
shell; em modo preventivo, pode bloquear a execução.

**Não confundir.** Um produto que monitora e alerta não necessariamente
bloqueia. É preciso verificar se está configurado em modo de observação,
detecção ou enforcement.

### Políticas de runtime

**Definição.** Regras que descrevem comportamentos permitidos ou
proibidos para workloads durante a execução.

**Exemplo.** Uma política permite que o processo principal leia arquivos
da aplicação, mas bloqueia a execução de binários inesperados e o acesso
a diretórios sensíveis.

**Não confundir.** Políticas de runtime não são o mesmo que
NetworkPolicy: as primeiras podem controlar processos, arquivos e
chamadas de sistema; NetworkPolicy controla tráfego de rede.

### Monitoramento de chamadas de sistema

**Definição.** Observação de system calls realizadas por processos,
permitindo identificar operações incompatíveis com o perfil esperado do
workload.

**Exemplo.** Um contêiner que normalmente atende requisições HTTP tenta
invocar uma chamada de sistema incomum para sua função, gerando um
alerta.

**Não confundir.** Monitorar chamadas de sistema não significa bloquear
todas elas. A detecção pode ser passiva; a prevenção depende de
mecanismos como seccomp ou ferramentas específicas de runtime.

### eBPF

**Definição.** eBPF é uma tecnologia do kernel Linux que permite
executar programas verificados em pontos específicos do kernel,
possibilitando observabilidade, filtragem e aplicação de políticas com
baixa sobrecarga em diversos cenários.

**Exemplo.** Uma ferramenta usa eBPF para observar eventos de processos
e conexões de rede associados a contêineres.

**Não confundir.** eBPF não é, por si só, uma solução de segurança nem
um produto de detecção. É uma tecnologia que pode ser utilizada para
construir observabilidade, networking e controles de segurança.

### Falco

**Definição.** Falco é um projeto de detecção de ameaças em runtime que
utiliza eventos do sistema para identificar comportamentos suspeitos por
meio de regras.

**Exemplo.** Uma regra gera alerta quando um contêiner inicia um shell,
modifica arquivos sensíveis ou acessa recursos inesperados.

**Não confundir.** Falco é principalmente um mecanismo de detecção e
alerta baseado em regras; não se deve presumir que toda regra resulte em
bloqueio automático.

### Resposta a incidentes em contêineres

**Definição.** Processo de identificar, conter, investigar, erradicar e
recuperar-se de incidentes que envolvem imagens, workloads, nós,
registros ou componentes do cluster.

**Exemplo.** Diante de um contêiner comprometido, a equipe isola a carga
de trabalho, preserva evidências, revoga credenciais, identifica a
imagem e o nó afetados, corrige a causa e implanta uma imagem confiável.

**Não confundir.** Excluir imediatamente o Pod pode destruir evidências
voláteis. A contenção deve ser coordenada com a preservação de
evidências e os requisitos operacionais.

### Imutabilidade de workloads

**Definição.** Prática de tratar instâncias de workload como
descartáveis e substituir instâncias alteradas por novas instâncias
construídas a partir de artefatos controlados, em vez de modificar
manualmente o contêiner em execução.

**Exemplo.** Uma correção é aplicada no código e na imagem; o Deployment
é atualizado para criar novos Pods com a imagem corrigida.

**Não confundir.** Imutabilidade não significa que o ambiente nunca
muda. Significa que mudanças são realizadas por substituição controlada
e rastreável, e não por alterações manuais e persistentes dentro da
instância.

### Quarentena e isolamento de workload

**Definição.** Ações para limitar a comunicação ou a operação de um
workload suspeito enquanto o incidente é investigado.

**Exemplo.** Uma política de rede restringe temporariamente o Pod
suspeito a um conjunto mínimo de destinos, enquanto a equipe coleta
evidências.

**Não confundir.** Quarentena não é erradicação. O workload pode
continuar comprometido; o objetivo inicial é limitar o impacto e
permitir investigação.

------------------------------------------------------------------------

# 5. Comparações rápidas: distinções que costumam gerar confusão

  -----------------------------------------------------------------------
  Conceitos                           Diferença essencial
  ----------------------------------- -----------------------------------
  Imagem × contêiner                  Imagem é o artefato/template;
                                      contêiner é a instância em
                                      execução.

  Contêiner × Pod                     Contêiner executa um processo; Pod
                                      é a unidade Kubernetes que pode
                                      agrupar um ou mais contêineres.

  Namespace Linux × namespace         O primeiro isola visões de recursos
  Kubernetes                          do kernel; o segundo organiza
                                      recursos da API e o escopo
                                      administrativo.

  Namespace × cgroup                  Namespace isola visões; cgroup
                                      limita e contabiliza recursos.

  Runtime × orquestrador              Runtime executa contêineres;
                                      orquestrador coordena workloads e
                                      recursos do cluster.

  API Server × scheduler × kubelet    API Server expõe/processa a API;
                                      scheduler escolhe o nó; kubelet
                                      atua no nó para executar os Pods.

  Autenticação × autorização          Autenticação identifica;
                                      autorização decide permissões.

  RBAC × NetworkPolicy                RBAC controla ações na API;
                                      NetworkPolicy controla tráfego de
                                      rede entre Pods.

  PSS × PSA                           PSS define perfis; PSA aplica os
                                      perfis por admissão.

  OpenShift Project × Kubernetes      Project é uma abstração OpenShift
  namespace                           baseada em namespace, com recursos
                                      adicionais da plataforma.

  SCC × PSA                           SCC é mecanismo OpenShift; PSA é
                                      mecanismo nativo Kubernetes.

  Tag × digest                        Tag é referência potencialmente
                                      mutável; digest identifica
                                      conteúdo.

  SBOM × scanner                      SBOM inventaria componentes;
                                      scanner procura problemas nos
                                      componentes e/ou na imagem.

  Assinatura × scanning               Assinatura verifica
                                      integridade/identidade; scanning
                                      busca vulnerabilidades ou outros
                                      achados.

  CVE × CVSS × EPSS                   CVE identifica; CVSS pontua
                                      severidade técnica; EPSS estima
                                      probabilidade de exploração.

  Secret × configuração               Secret contém informação sensível;
                                      configuração comum não é
                                      necessariamente confidencial.

  Base64 × criptografia               Base64 é codificação reversível,
                                      não proteção criptográfica.

  CI × Continuous Delivery ×          CI integra e valida; Delivery
  Continuous Deployment               mantém pronto para implantar;
                                      Deployment implanta automaticamente
                                      em produção.

  SAST × DAST × SCA                   SAST analisa código/artefato
                                      estaticamente; DAST testa aplicação
                                      em execução; SCA analisa
                                      dependências.

  Ingress resource × NetworkPolicy    Ingress descreve roteamento HTTP(S)
                                      externo; NetworkPolicy restringe
                                      tráfego de Pods.

  Service mesh × CNI                  CNI fornece conectividade e pode
                                      aplicar NetworkPolicy; service mesh
                                      gerencia comunicação entre
                                      serviços, identidade e mTLS.

  Logs × métricas × traces            Logs registram eventos; métricas
                                      quantificam comportamento; traces
                                      acompanham requisições
                                      distribuídas.

  Monitoramento × detecção × resposta Monitoramento coleta/observa;
                                      detecção identifica ameaças;
                                      resposta contém e trata incidentes.

  IoC × IoA                           IoC aponta para artefato/evidência;
                                      IoA aponta para comportamento
                                      indicativo de ataque.

  Detecção × prevenção em runtime     Detecção alerta; prevenção bloqueia
                                      ou interrompe a ação.
  -----------------------------------------------------------------------

------------------------------------------------------------------------

# 6. Referências teóricas e técnicas

As referências abaixo são fontes primárias ou documentos de referência
amplamente utilizados. Para estudo e uso consultivo, recomenda-se
consultar a edição vigente e verificar a compatibilidade com a versão
concreta do Kubernetes, OpenShift, runtime e CNI adotados.

## 6.1. Normas e publicações de segurança

1.  **NIST SP 800-190 --- Application Container Security Guide.**
    Publicação de referência para riscos e recomendações de segurança de
    contêineres, incluindo imagens, registros, orquestradores e hosts.\
    https://csrc.nist.gov/pubs/sp/800/190/final

2.  **NIST SP 800-204 --- Security Strategies for Microservices-based
    Application Systems.** Estratégias de segurança para aplicações
    baseadas em microsserviços, incluindo gateways, service mesh,
    autenticação e autorização.\
    https://csrc.nist.gov/pubs/sp/800/204/final

3.  **NIST SP 800-204A --- Building Secure Microservices-based
    Applications Using Service-Mesh Architecture.** Arquitetura de
    service mesh e controles de segurança para microsserviços.\
    https://csrc.nist.gov/pubs/sp/800/204/a/final

4.  **NIST SP 800-218 --- Secure Software Development Framework
    (SSDF).** Práticas de desenvolvimento seguro e redução de riscos na
    cadeia de fornecimento de software.\
    https://csrc.nist.gov/pubs/sp/800/218/final

5.  **NIST SP 800-161 Rev. 1 --- Cybersecurity Supply Chain Risk
    Management Practices for Systems and Organizations.** Gestão de
    riscos de cibersegurança na cadeia de fornecimento.\
    https://csrc.nist.gov/pubs/sp/800/161/r1/upd1/final

6.  **CISA --- Kubernetes Hardening Guidance.** Recomendações de
    endurecimento de clusters Kubernetes, incluindo identidade, RBAC,
    rede, Pods e monitoramento.\
    https://www.cisa.gov/resources-tools/resources/kubernetes-hardening-guidance

7.  **CIS Kubernetes Benchmark.** Referência de configuração segura para
    componentes e recursos Kubernetes. Deve-se utilizar a versão
    correspondente à distribuição e à versão do cluster.\
    https://www.cisecurity.org/benchmark/kubernetes

8.  **CIS Docker Benchmark.** Recomendações de configuração segura para
    hosts e componentes Docker.\
    https://www.cisecurity.org/benchmark/docker

## 6.2. Documentação oficial de plataformas e padrões

9.  **Kubernetes Documentation --- Security.** Documentação oficial dos
    mecanismos de segurança Kubernetes.\
    https://kubernetes.io/docs/concepts/security/

10. **Kubernetes Documentation --- Pod Security Standards.** Definição
    dos níveis Privileged, Baseline e Restricted.\
    https://kubernetes.io/docs/concepts/security/pod-security-standards/

11. **Kubernetes Documentation --- Pod Security Admission.** Aplicação
    dos padrões por meio dos modos enforce, audit e warn.\
    https://kubernetes.io/docs/concepts/security/pod-security-admission/

12. **Kubernetes Documentation --- Network Policies.** Semântica de
    políticas de rede, seleção de Pods e direções ingress/egress.\
    https://kubernetes.io/docs/concepts/services-networking/network-policies/

13. **Kubernetes Documentation --- RBAC Authorization.** Roles,
    ClusterRoles e bindings.\
    https://kubernetes.io/docs/reference/access-authn-authz/rbac/

14. **Kubernetes Documentation --- Secrets.** Uso, riscos e proteção de
    objetos Secret.\
    https://kubernetes.io/docs/concepts/configuration/secret/

15. **Kubernetes Documentation --- Auditing.** Registro de eventos da
    API Kubernetes.\
    https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/

16. **Kubernetes Documentation --- RuntimeClass.** Seleção de
    configurações de runtime para Pods.\
    https://kubernetes.io/docs/concepts/containers/runtime-class/

17. **Red Hat OpenShift Documentation.** Documentação oficial da
    plataforma; consultar a versão utilizada.\
    https://docs.openshift.com/

18. **Red Hat OpenShift --- Security Context Constraints.** Referência
    para SCC e restrições de segurança de Pods no OpenShift.\
    https://docs.openshift.com/container-platform/latest/authentication/managing-security-context-constraints.html

19. **Open Container Initiative (OCI) --- Runtime Specification e Image
    Specification.** Especificações abertas relacionadas ao formato e à
    execução de contêineres.\
    https://opencontainers.org/

20. **Container Network Interface (CNI).** Especificação e projetos
    relacionados à integração de rede de contêineres.\
    https://www.cni.dev/

## 6.3. Cadeia de fornecimento, imagens e vulnerabilidades

21. **SLSA --- Supply-chain Levels for Software Artifacts.** Modelo de
    níveis e requisitos para aumentar a integridade da cadeia de
    fornecimento e do processo de build.\
    https://slsa.dev/

22. **in-toto.** Framework para registrar e verificar etapas da cadeia
    de fornecimento de software.\
    https://in-toto.io/

23. **Sigstore / Cosign.** Ferramentas e infraestrutura para assinatura
    e verificação de artefatos.\
    https://docs.sigstore.dev/

24. **SPDX --- Software Bill of Materials.** Padrão para representação
    de informações sobre componentes e licenças de software.\
    https://spdx.dev/

25. **CycloneDX.** Padrão para SBOM e informações de segurança
    relacionadas à cadeia de fornecimento.\
    https://cyclonedx.org/

26. **NVD --- National Vulnerability Database.** Base de dados de
    vulnerabilidades e informações associadas, incluindo CVSS.\
    https://nvd.nist.gov/

27. **FIRST --- Common Vulnerability Scoring System (CVSS).**
    Especificação e documentação do sistema de pontuação de severidade.\
    https://www.first.org/cvss/

28. **FIRST --- Exploit Prediction Scoring System (EPSS).** Modelo e
    dados para estimar probabilidade de exploração de vulnerabilidades.\
    https://www.first.org/epss/

29. **OWASP Software Component Verification Standard (SCVS).**
    Referência para verificação de componentes e cadeia de
    fornecimento.\
    https://scvs.owasp.org/

## 6.4. Segurança de aplicações e runtime

30. **OWASP Software Assurance Maturity Model (SAMM).** Modelo de
    maturidade para integrar segurança ao ciclo de desenvolvimento.\
    https://owaspsamm.org/

31. **OWASP Application Security Verification Standard (ASVS).**
    Requisitos de verificação de segurança de aplicações.\
    https://owasp.org/www-project-application-security-verification-standard/

32. **Falco Documentation.** Documentação de detecção de ameaças em
    runtime baseada em eventos e regras.\
    https://falco.org/docs/

33. **Linux Kernel Documentation --- Control Group v2.** Referência
    técnica de cgroups.\
    https://docs.kernel.org/admin-guide/cgroup-v2.html

34. **Linux man-pages --- namespaces(7).** Referência técnica sobre
    namespaces Linux.\
    https://man7.org/linux/man-pages/man7/namespaces.7.html

35. **Linux man-pages --- seccomp(2).** Referência técnica sobre o
    mecanismo seccomp.\
    https://man7.org/linux/man-pages/man2/seccomp.2.html

36. **eBPF Documentation.** Documentação técnica sobre eBPF e seus usos
    no kernel Linux.\
    https://docs.ebpf.io/

------------------------------------------------------------------------

# 7. Roteiro de revisão para prova e consulta

Use as perguntas abaixo para verificar se os conceitos foram
compreendidos, sem depender apenas da memorização de definições.

1.  Por que contêineres não são equivalentes a máquinas virtuais? Qual é
    o papel de namespaces e cgroups?
2.  Qual a diferença entre imagem, contêiner, Pod, runtime e
    orquestrador?
3.  Quais componentes formam o plano de controle Kubernetes? Qual é a
    responsabilidade de API Server, etcd e scheduler?
4.  Como autenticação, autorização RBAC e admission control se
    complementam?
5.  Qual a diferença entre Pod Security Standards e Pod Security
    Admission?
6.  O que são SCCs no OpenShift e por que não devem ser confundidas com
    recursos nativos do Kubernetes?
7.  Por que tags de imagem podem ser menos confiáveis que digests para
    fixar versões?
8.  O que SBOM, scanning, assinatura e proveniência demonstram --- e o
    que não demonstram?
9.  Por que uma imagem assinada ainda pode conter vulnerabilidades?
10. Qual a diferença entre CVE, CVSS e EPSS? Por que a priorização deve
    ser contextual?
11. Por que Base64 não protege um Secret? Quais controles protegem
    segredos em repouso, em trânsito e durante o uso?
12. Por que namespaces Kubernetes não constituem, isoladamente, uma
    fronteira forte de segurança?
13. Como NetworkPolicy, RBAC, Service e Ingress se diferenciam?
14. Qual é o papel do CNI na aplicação de NetworkPolicy?
15. Qual a diferença entre Continuous Delivery e Continuous Deployment?
16. Como SAST, DAST, SCA, IaC scanning e secret scanning se
    complementam?
17. Por que runners de CI precisam ser isolados e receber credenciais de
    escopo mínimo?
18. Como GitOps ajuda a detectar e reduzir drift de configuração?
19. Qual a diferença entre logs, métricas, traces e auditoria do
    Kubernetes?
20. Como distinguir IoCs de IoAs? O que são falsos positivos e falsos
    negativos?
21. Qual a diferença entre monitoramento, detecção e prevenção em
    runtime?
22. Por que a resposta a incidentes deve considerar preservação de
    evidências antes de eliminar um Pod suspeito?

## Síntese final

A segurança de ambientes de contêineres e orquestração deve ser tratada
como uma cadeia de controles:

1.  **Construção:** código, dependências, imagens-base, ferramentas e
    credenciais de build.
2.  **Distribuição:** registros, controle de acesso, assinatura,
    proveniência e integridade.
3.  **Implantação:** RBAC, admission control, políticas de segurança de
    Pods, identidade e configuração.
4.  **Comunicação:** segmentação, NetworkPolicy, CNI, TLS/mTLS e service
    mesh.
5.  **Execução:** menor privilégio, isolamento, seccomp, MAC, proteção
    de segredos e políticas de runtime.
6.  **Operação:** logs, métricas, traces, auditoria, detecção, resposta
    e gestão contínua de vulnerabilidades.

Nenhum controle isolado garante segurança. A defesa depende da
combinação de controles preventivos, detectivos e corretivos, aplicados
de forma coerente ao risco e à arquitetura do ambiente.
