# snmpenum — cliente SNMP v1/v2c em Go puro: walk, get, brute de community e presets de enumeração de Windows

Por que existe: o host não tem `snmpwalk`, `snmpget`, `onesixtyone` nem `pysnmp`, e o
`portscan` do repositório **não faz UDP** — resultado prático: a superfície UDP nunca
era olhada. Na máquina 03 ("Overlooked") o agente SNMP com community `public` era
justamente o vetor, e nenhuma ferramenta do arsenal o teria encontrado.

O preset `windows` percorre as subárvores que entregam informação de verdade num
Windows: lista de usuários locais (LanMgr MIB), shares, processos em execução COM SUAS
LINHAS DE COMANDO (onde credenciais aparecem), software instalado, discos, interfaces
e conexões TCP.
