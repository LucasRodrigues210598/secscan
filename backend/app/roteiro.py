"""Testes que nenhuma ferramenta faz sozinha: dependem de entender o negócio."""

ITENS = [
    ("dono-do-registro", "Acesso", "Um cliente consegue ver dados de outro?",
     "Crie duas contas de teste, A e B. Com a conta A, abra um pedido e copie o endereço. Entre com a conta B e abra o mesmo endereço.",
     "A conta B recebe um erro de acesso negado, sem nenhum dado da conta A."),
    ("alterar-de-outro", "Acesso", "Um cliente consegue alterar dados de outro?",
     "Com a conta B, tente editar ou excluir um registro da conta A trocando o número (ID) no endereço ou no pedido.",
     "O servidor recusa e o registro da conta A continua igual."),
    ("area-admin", "Acesso", "Um usuário comum entra na área de administração?",
     "Sem login, e depois com uma conta comum, abra direto os endereços do painel administrativo.",
     "Você é barrado, e nenhum dado aparece nem por um instante."),
    ("virar-admin", "Acesso", "Dá para virar administrador sozinho?",
     "No cadastro ou na edição de perfil, inclua campos como `role: admin` ou `isAdmin: true` nos dados enviados.",
     "O servidor ignora esses campos."),
    ("preco", "Pagamento", "Dá para mudar o preço antes de pagar?",
     "Em ambiente de teste do meio de pagamento, altere o valor ou a quantidade nos dados enviados ao finalizar a compra. Tente também valor negativo.",
     "O servidor recalcula o preço a partir do cadastro e ignora o valor enviado."),
    ("aviso-pagamento", "Pagamento", "Dá para forjar a confirmação de pagamento?",
     "Em ambiente de teste, envie um aviso de pagamento falso ao endereço que recebe as confirmações (webhook).",
     "O sistema confere a assinatura e consulta o meio de pagamento antes de liberar o pedido."),
    ("cupom", "Pagamento", "Dá para usar um cupom ou crédito mais de uma vez?",
     "Em ambiente de teste, use o mesmo cupom em duas abas, finalizando quase ao mesmo tempo.",
     "Só uma das compras recebe o desconto."),
    ("forca-bruta", "Login", "O login limita tentativas de senha?",
     "Na sua própria conta de teste, erre a senha umas 15 vezes seguidas.",
     "O sistema passa a exigir espera ou verificação extra."),
    ("recuperar-senha", "Login", "A recuperação de senha é segura?",
     "Peça a recuperação da sua conta de teste. Use o link duas vezes e peça também para um e-mail que não existe.",
     "O link só funciona uma vez, e a mensagem não revela se o e-mail tem cadastro."),
    ("sair", "Login", "Sair da conta encerra mesmo o acesso?",
     "Entre, saia e use o botão Voltar do navegador. Troque a senha e veja se outro aparelho continua conectado.",
     "Os dados não aparecem mais, e a troca de senha desconecta os outros aparelhos."),
    ("envio-arquivo", "Dados", "O envio de arquivos aceita qualquer coisa?",
     "Tente enviar um arquivo `.html` e outro muito grande onde se espera uma foto.",
     "O servidor recusa os dois."),
    ("mensagem-erro", "Dados", "As mensagens de erro revelam demais?",
     "Digite textos estranhos, como uma aspa simples, em buscas e formulários.",
     "Aparece uma mensagem simples, sem trechos de código, SQL ou caminhos do servidor."),
]
IDS = {i[0] for i in ITENS}


def listar(respostas):
    return [{"id": i, "grupo": g, "pergunta": p, "como": c, "esperado": e,
             "status": respostas.get(i, {}).get("status", "pendente"),
             "nota": respostas.get(i, {}).get("nota", "")} for i, g, p, c, e in ITENS]
