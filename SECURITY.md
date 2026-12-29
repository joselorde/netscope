# Política de Segurança

## Reportar uma vulnerabilidade

Se encontrares uma vulnerabilidade de segurança no **NetScope**, contacta o mantenedor através do perfil [joselorde](https://github.com/joselorde) antes de divulgar detalhes publicamente.

## Uso responsável

O NetScope destina-se exclusivamente à análise, diagnóstico e auditoria de redes **próprias ou expressamente autorizadas**.

## Ao abrir Issues ou pedir ajuda

**Nunca** partilhes nem anexes:
- `backend/data/netscope.db` ou qualquer base de dados local
- `.env` ou chaves de API de IA (OpenAI, Gemini, etc.)
- Listas de dispositivos reais, endereços MAC/IP públicos ou relatórios sensíveis da tua rede

## Integridade dos binários

Os executáveis publicados em **GitHub Releases** não têm assinatura digital (*code signing*). Confirma sempre o hash SHA-256 no ficheiro `SHA256SUMS.txt` incluído na Release antes de executar.
