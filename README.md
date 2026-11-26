# Quem Tá na Porta?

**A porta 3000 está ocupada. Por quem?**

Um utilitário em Rust para Windows 10/11 x64. Abre como uma janela nativa, sem Electron, sem servidor e sem instalação.

## Como usar

1. Extraia o ZIP completo e abra `Quem-Ta-na-Porta.exe`. O executável não é assinado.
2. Busque `:3000` para uma porta exata, `pid:42` para um PID exato, ou digite o nome do programa. Use os filtros TCP/UDP e **F5** para atualizar.
3. Selecione uma porta para ver o programa, PID, endereço, estado e caminho, quando o Windows permitir.
4. Prefira fechar o programa normalmente. **Encerrar processo…** é uma ação forçada e só executa após confirmação. Alterações não salvas podem ser perdidas.

O app consulta as tabelas locais do Windows para IPv4/IPv6 ([TCP](https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) e [UDP](https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable)). Não escaneia redes, não envia telemetria, não solicita privilégios de administrador e não executa processos em segundo plano após fechar.

O encerramento revalida horário de criação, imagem, porta, sessão e usuário do processo. Processos críticos, da pasta do Windows, do próprio app ou que não puderem ser verificados não são encerrados. Uma porta compartilhada ainda pode permanecer ocupada por outro processo.

## Compilar e testar

Num Windows com Rust estável e as ferramentas de compilação C++ da Microsoft:

```powershell
cargo test --locked
cargo run --locked --release
```

Os testes incluem decodificação das tabelas e filtros. No Windows, também abrem sockets de teste em loopback e verificam o PID e a proteção contra o app se encerrar. Esses testes não encerram programas reais. Nesta versão, o binário x64 foi compilado com a toolchain GNU; a janela e as APIs reais ainda precisam de validação em um Windows físico.

Licença [MIT](LICENSE). O ZIP inclui os avisos das dependências.
