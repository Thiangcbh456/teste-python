import customtkinter as ctk
import subprocess
import threading
import socket
from queue import Queue
import os
import platform
import csv
from datetime import datetime

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Network Analyzer Pro - v2.0")
        self.geometry("750x750")
        self.protocol("WM_DELETE_WINDOW", self.sair_total)

        self.ativos_detalhes = [] 
        self.ips_livres = []

        # UI Elements
        self.label = ctk.CTkLabel(self, text="NETWORK ANALYZER PRO", font=("Roboto", 26, "bold"))
        self.label.pack(pady=15)

        self.frame_topo = ctk.CTkFrame(self)
        self.frame_topo.pack(pady=10, padx=20, fill="x")

        self.entry = ctk.CTkEntry(self.frame_topo, placeholder_text="Prefixo (ex: 192.168.18)", height=35)
        self.entry.pack(side="left", padx=10, pady=10, expand=True, fill="x")
        self.entry.bind("<Return>", lambda e: self.start_scan())

        self.btn_scan = ctk.CTkButton(self.frame_topo, text="INICIAR ANÁLISE", command=self.start_scan, fg_color="#1f538d")
        self.btn_scan.pack(side="right", padx=10, pady=10)

        # Barra de Progresso
        self.progress = ctk.CTkProgressBar(self, orientation="horizontal")
        self.progress.set(0)
        self.progress.pack(pady=5, padx=20, fill="x")

        # Tabs para organizar Ativos e Livres
        self.tabview = ctk.CTkTabview(self, width=700, height=350)
        self.tabview.pack(pady=10, padx=20)
        self.tab_ativos = self.tabview.add("DISPOSITIVOS ATIVOS")
        self.tab_livres = self.tabview.add("ENDEREÇOS LIVRES")

        self.txt_ativos = ctk.CTkTextbox(self.tab_ativos, width=650, height=300, font=("Consolas", 12))
        self.txt_ativos.pack(fill="both", expand=True)

        self.txt_livres = ctk.CTkTextbox(self.tab_livres, width=650, height=300, font=("Consolas", 12), fg_color="#1a1a1a")
        self.txt_livres.pack(fill="both", expand=True)

        self.status_label = ctk.CTkLabel(self, text="Pronto para diagnóstico", font=("Roboto", 14))
        self.status_label.pack(pady=5)

        # Botões de Ação
        self.frame_base = ctk.CTkFrame(self, fg_color="transparent")
        self.frame_base.pack(pady=15, fill="x")

        self.btn_csv = ctk.CTkButton(self.frame_base, text="GERAR RELATÓRIO CSV", command=self.exportar_csv, fg_color="#2e7d32", state="disabled")
        self.btn_csv.pack(side="left", padx=15, expand=True)

        self.btn_limpar = ctk.CTkButton(self.frame_base, text="LIMPAR TUDO", command=self.reset_app, fg_color="#404040")
        self.btn_limpar.pack(side="left", padx=15, expand=True)

        self.btn_sair = ctk.CTkButton(self.frame_base, text="FECHAR", command=self.sair_total, fg_color="#a11d1d")
        self.btn_sair.pack(side="left", padx=15, expand=True)

    def check_services(self, ip):
        ports = {80: "Web/Cam", 445: "PC/Server", 3389: "RDP"}
        for port, desc in ports.items():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.04)
                if s.connect_ex((ip, port)) == 0: return desc
        return "Dispositivo"

    def start_scan(self):
        prefixo = self.entry.get().strip()
        if not prefixo: return
        
        self.ativos_detalhes = []
        self.ips_livres = []
        self.txt_ativos.delete("0.0", "end")
        self.txt_livres.delete("0.0", "end")
        self.btn_scan.configure(state="disabled")
        self.btn_csv.configure(state="disabled")
        self.progress.set(0)
        
        threading.Thread(target=self.run_scan, args=(prefixo,), daemon=True).start()

    def run_scan(self, prefixo):
        if prefixo.endswith('.'): prefixo = prefixo[:-1]
        fila = Queue()
        ips_que_responderam = set()
        
        si = None
        cf = 0
        if platform.system() == "Windows":
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            cf = subprocess.CREATE_NO_WINDOW

        for i in range(1, 255): fila.put(f"{prefixo}.{i}")

        total = 254
        processados = 0

        def worker():
            nonlocal processados
            while not fila.empty():
                ip = fila.get()
                comando = ["ping", "-n", "1", "-w", "400", ip]
                try:
                    res = subprocess.run(comando, capture_output=True, startupinfo=si, creationflags=cf)
                    if res.returncode == 0:
                        ips_que_responderam.add(ip)
                        try: nome = socket.gethostbyaddr(ip)[0]
                        except: nome = "N/A"
                        
                        servico = self.check_services(ip)
                        self.ativos_detalhes.append({"IP": ip, "Status": "OCUPADO", "Tipo": servico, "Nome": nome})
                        self.after(0, lambda i=ip, s=servico, n=nome: self.txt_ativos.insert("end", f"[+] {i.ljust(15)} | {s.ljust(10)} | {n}\n"))
                except: pass
                
                processados += 1
                self.after(0, lambda p=processados: self.progress.set(p/total))
                fila.task_done()

        threads = []
        for _ in range(70):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            threads.append(t)

        fila.join()

        # Lógica para listar os LIVRES
        for i in range(1, 255):
            ip_teste = f"{prefixo}.{i}"
            if ip_teste not in ips_que_responderam:
                self.ips_livres.append(ip_teste)
                self.after(0, lambda it=ip_teste: self.txt_livres.insert("end", f"[ ] LIVRE: {it}\n"))

        self.after(0, self.finalizar_ui)

    def finalizar_ui(self):
        qtd = len(self.ativos_detalhes)
        livres = len(self.ips_livres)
        self.status_label.configure(text=f"Análise Completa! Ativos: {qtd} | Livres: {livres}", text_color="#4dbd74")
        self.btn_scan.configure(state="normal")
        self.btn_csv.configure(state="normal")

    def exportar_csv(self):
        filename = f"scan_rede_{datetime.now().strftime('%d%m%Y_%H%M')}.csv"
        # Exporta tanto ativos quanto uma lista de referência dos livres
        dados_finais = self.ativos_detalhes + [{"IP": ip, "Status": "LIVRE", "Tipo": "-", "Nome": "-"} for ip in self.ips_livres]
        
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=["IP", "Status", "Tipo", "Nome"])
            writer.writeheader()
            writer.writerows(dados_finais)
        
        self.status_label.configure(text=f"CSV gerado com sucesso: {filename}", text_color="yellow")

    def reset_app(self):
        self.entry.delete(0, 'end')
        self.txt_ativos.delete("0.0", "end")
        self.txt_livres.delete("0.0", "end")
        self.progress.set(0)
        self.btn_csv.configure(state="disabled")

    def sair_total(self):
        self.destroy()
        os._exit(0)

if __name__ == "__main__":
    app = App()
    app.mainloop()