# SIGF Saúde 2027 — v0.1.0
Fundação experimental, não homologada. Use somente dados fictícios.

## Teste local
1. Instale Node.js 22 e execute `npm install`.
2. Crie um projeto Atlas M0 e um usuário de banco restrito ao banco de testes. Autorize somente o IP necessário. Copie `.env.example` para `.env` e preencha MONGODB_URI. Nunca envie esse arquivo ao GitHub.
3. Gere uma chave com `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"` e coloque em TOTP_KEY. Guarde-a de forma segura.
4. Defina BOOTSTRAP_PASSWORD temporariamente no ambiente local (mínimo 14 caracteres), execute `npm run bootstrap`, informe o usuário e remova a variável. Não compartilhe a senha. Configure o autenticador no primeiro login.
5. Execute `npm start` e abra http://localhost:3000.

## Hospedagem gratuita (após teste local)
Crie repositório privado institucional, envie os arquivos exceto .env e node_modules. Crie serviço web Free no Render conectado ao repositório; build `npm install`, start `npm start`. Configure as variáveis do render.yaml, APP_ORIGIN com a URL HTTPS exata do serviço, sem barra final. Autorize os IPs de saída aplicáveis no Atlas; não abra acesso indiscriminado. Não use dados reais antes de validar isolamento, conectividade, backup e segurança. Confirme que todos os serviços selecionados são gratuitos antes de criar. Nenhuma conta externa foi criada por esta entrega.

## Escopo e limitações
Login, sessão com expiração, hash scrypt, TOTP obrigatório para perfis privilegiados, cadastro inicial de usuários, preferências de painel e auditoria básica. Setores são rótulos nesta fase; autorização por setor para registros financeiros ainda não existe, pois não há endpoints financeiros. Recuperação de senha/2FA, revogação administrativa, edição de usuários, auditoria completa, backups, importação LOA e módulos financeiros pendentes. Não há dados reais ou brasão oficial incluídos. Dependências ainda não instaladas e testes de integração não executados. `npm run check` verifica sintaxe apenas. Antes de produção: revisar segurança, testar fluxo completo, concorrência, limites gratuitos e restauração; fixar dependências com package-lock.json gerado por npm install e versioná-lo. 
