# NetScope

Aplicação de análise, diagnóstico e auditoria de rede local com backend **FastAPI (Python)** e frontend **React / TypeScript / Vite**.

---

## Principais Funcionalidades

- Descoberta de dispositivos na rede local e resolução de fabricante (OUI).
- Diagnósticos de rede (ping, traceroute, DNS, testes de conectividade e velocidade).
- Auditoria básica de segurança, segmentação/VLANs e comparação *antes/depois*.
- Integração opcional com *Nmap / Zenmap* e assistente de IA configurável pelo utilizador (ex.: Ollama local ou API externa).
- Exportação de resultados e monitorização contínua.

---

## Executar a partir do Código-Fonte

### Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python ..\start_netscope.py
```

### Frontend (desenvolvimento)
```powershell
cd frontend
npm install
npm run dev
```

## Download (Releases)

As builds portáteis Windows 11 (`NetScope-Portable-Win11-v2.0.1-clean.zip`) **não fazem parte do código-fonte Git** e estão disponíveis em **[Releases](https://github.com/joselorde/netscope/releases)** (com `SHA256SUMS.txt`).

> **Nota sobre Windows SmartScreen / Antivírus:** os executáveis empacotados com PyInstaller não têm certificado digital (*code signing*), pelo que o Windows SmartScreen ou o antivírus podem mostrar um aviso. Confirma o hash em `SHA256SUMS.txt` ou executa a partir do código-fonte.

---

## Privacidade, Segurança e Uso Responsável

- **Uso responsável:** utiliza o NetScope apenas em redes próprias ou expressamente autorizadas.
- Todos os dados de varrimento, histórico e configurações (incluindo eventuais chaves de API de IA) são guardados localmente em `backend/data/netscope.db`.
- O `.gitignore` exclui automaticamente `data/`, `*.db`, `.env*`, `backups/`, `*.bak*`, `*.exe` e `*.zip`.
- **Opcional OUI alargado:** se quiseres uma lista OUI adicional, coloca um ficheiro `oui.txt` em `backend/data/oui.txt`.
- Consulta a [Política de Segurança](SECURITY.md) antes de abrir *Issues*.

## Licença

Distribuído sob a licença **MIT** — ver ficheiro [LICENSE](LICENSE).
