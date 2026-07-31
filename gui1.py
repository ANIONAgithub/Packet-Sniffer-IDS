import binascii
import tkinter as tk
from tkinter import ttk
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.sendrecv import sniff
from scapy.packet import Raw
import threading
import capture
import Raw_application
import Scanner


class PacketViewer:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Packet Viewer")
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        width = screen_width // 2 + 500
        height = screen_height // 2 + 100
        x = (screen_width - width) // 2
        y = (screen_height - height) // 2 - 100
        self.root.geometry(f"{width}x{height}+{x}+{y}")

        # Layout setup
        main_paned = tk.PanedWindow(self.root, orient=tk.VERTICAL, sashrelief=tk.RAISED, showhandle=True)
        main_paned.pack(fill=tk.BOTH, expand=True)

        # Top: TreeView Frame
        frame = tk.Frame(main_paned, bg="white")
        frame.config(width=screen_width - 100, height=screen_height - 50)
        frame.pack(pady=50)
        main_paned.add(frame, stretch="always")

        # Bottom: Raw + Report
        packet_frame = tk.Frame(main_paned)
        # main_paned.add(packet_frame, height=400, minsize=200)
        #main_paned.add(packet_frame, height=400, maxsize=400)
        main_paned.add(packet_frame, minsize=200)
        main_paned.paneconfigure(packet_frame, stretch='always')

        # Lock maximum height dynamically after the window is resized
        def limit_bottom_pane_height(event=None):
            total_height = main_paned.winfo_height()
            max_height = 300
            current_height = packet_frame.winfo_height()

            if current_height > max_height:
                # Reduce the pane height if it exceeds the max
                main_paned.sash_place(0, 0, total_height - max_height)

        # Bind resize event to enforce the max height
        self.root.bind("<Configure>", limit_bottom_pane_height)

        packet_paned = tk.PanedWindow(packet_frame, orient=tk.HORIZONTAL, sashrelief=tk.RAISED,
                                      sashwidth=10, showhandle=True)
        packet_paned.pack(fill="both", expand=True)

        # Left: Raw Data
        left = tk.Frame(packet_paned, bg="#9b94b8")
        raw_label = tk.Label(left, text="Raw Data", font=('Arial', 11, 'bold italic'), bg="#9b94b8", fg="black")
        raw_label.pack(anchor="w", padx=10, pady=(5, 0))  # Left-align with some padding
        self.raw_text = tk.Text(left, wrap=tk.NONE, font=('Courier', 10,'bold italic'), bg="#f2e6ff", fg='black')
        scrollbar_left = ttk.Scrollbar(left, orient="vertical", command=self.raw_text.yview)
        self.raw_text.configure(yscrollcommand=scrollbar_left.set)
        self.raw_text.pack(side="left", fill="both", expand=True)
        scrollbar_left.pack(side="right", fill="y")
        packet_paned.add(left, stretch="always")

        # Right: Report
        right = tk.Frame(packet_paned, bg="#9b94b8")#"#8a83a6","#797294"
        raw_label = tk.Label(right, text="Scaning Report", font=('Arial', 11, 'bold italic'), bg="#9b94b8", fg="black")
        raw_label.pack(anchor="w", padx=10, pady=(5, 0))  # Left-align with some padding
        self.report_text = tk.Text(right, wrap=tk.WORD, font=('Arial', 10,'bold italic'), bg="#d8cde0", fg='black')
        scrollbar_right = ttk.Scrollbar(right, orient="vertical", command=self.report_text.yview)
        self.report_text.configure(yscrollcommand=scrollbar_right.set)
        self.report_text.pack(side="left", fill="both", expand=True)
        scrollbar_right.pack(side="right", fill="y")
        packet_paned.add(right, stretch="always")

        # TreeView setup
        violet_mixed = "#9b94b8"
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview.Heading", background=violet_mixed, foreground="White",
                        font=("Arial", 9, "bold italic"), padding=[5, 5])
        style.configure("Treeview", rowheight=20, font=("Arial", 8, "bold italic"), padding=[4, 4])

        self.tree = ttk.Treeview(frame, columns=(
            "NO", "TIME", "SOURCE", "DESTINATION", "PROTOCOL", "CHKSUM", "LENGTH", "INFORMATION"), show="headings")

        columns = [
            ("NO", 50), ("TIME", 100), ("SOURCE", 150), ("DESTINATION", 150),
            ("PROTOCOL", 100), ("CHKSUM", 80), ("LENGTH", 80), ("INFORMATION", 600)
        ]
        for col, width in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=width)

        y_scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=y_scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        y_scrollbar.pack(side="right", fill="y")

        self.tree.tag_configure("blue", background="#d8cde0", foreground="Black")
        self.tree.tag_configure("sky", background="#f2e6ff", foreground="Black")
        self.tree.tag_configure("red", background="Red", foreground="Black")


        # Event binding
        self.auto_scroll_active = True
        self.tree.bind("<Button-1>", self.disable_autoscroll)
        self.tree.bind("<MouseWheel>", self.disable_autoscroll)
        self.tree.bind("<ButtonRelease-1>", self.check_scroll_position)
        self.tree.bind("<<TreeviewSelect>>", self.show_packet_details)
        self.monitor_scroll()

        # Data store
        self.packet_data = {}
        self.current_packet_id = 0

        # Start packet capture
        threading.Thread(target=self.start_sniffing, daemon=True).start()

    def insert(self, packet_id, time, source, destination, protocol, chksum, length, information, color, raw_data, scan_report):
        packet_id_str = str(packet_id)
        self.packet_data[packet_id_str] = {
            "raw": raw_data if raw_data else b'',
            "report": scan_report if scan_report else "No scan report available"
        }

        self.tree.insert("", "end", iid=packet_id_str,
                         values=(packet_id, time, source, destination, protocol, chksum, length, information),
                         tags=(color))

    def show_packet_details(self, event=None):
        selected = self.tree.selection()
        if not selected:
            return

        packet_id = selected[0]
        data = self.packet_data.get(packet_id, {})

        self.raw_text.config(state=tk.NORMAL)
        self.report_text.config(state=tk.NORMAL)
        self.raw_text.delete(1.0, tk.END)
        self.report_text.delete(1.0, tk.END)

        # Raw data (hex + ASCII)
        raw_bytes = data.get("raw", b'')
        if raw_bytes:
            try:
                hex_str = binascii.hexlify(raw_bytes).decode('ascii')
                ascii_str = ''.join([chr(b) if 32 <= b <= 126 else '.' for b in raw_bytes])
                output = []
                for i in range(0, len(hex_str), 32):
                    offset = f"{i // 2:04x}"
                    hex_part = ' '.join([hex_str[j:j + 2] for j in range(i, min(i + 32, len(hex_str)), 2)])
                    ascii_part = ascii_str[i // 2:(i // 2) + 16]
                    output.append(f"{offset}  {hex_part.ljust(47)}  {ascii_part}")
                self.raw_text.insert(tk.END, '\n'.join(output))
            except Exception as e:
                self.raw_text.insert(tk.END, f"Error displaying raw data: {str(e)}")
        else:
            self.raw_text.insert(tk.END, "No raw data available.")

        report = data.get("report", "No scan report available")
        self.report_text.insert(tk.END, report)

        self.raw_text.config(state=tk.DISABLED)
        self.report_text.config(state=tk.DISABLED)

    def monitor_scroll(self):
        if self.auto_scroll_active:
            last_item = self.tree.get_children()
            if last_item:
                self.tree.see(last_item[-1])
        self.root.after(100, self.monitor_scroll)

    def disable_autoscroll(self, event):
        self.auto_scroll_active = False

    def check_scroll_position(self, event=None):
        pos = self.tree.yview()
        if pos[1] >= 0.95:
            self.auto_scroll_active = True

    def start_sniffing(self):
        sniff(iface="Wi-Fi", prn=self.packet_distribution, store=0)

    def packet_distribution(self, packet):
        try:
            if not packet.haslayer(Raw):
                capture.Raw_less_distribution(packet)
            else:
                Raw_application.Raw_packet_distribution(packet)
        except Exception as e:
            self.current_packet_id += 1
            packet_id = self.current_packet_id
            time = capture.Time(packet)
            color = capture.color(packet_id)
            total_length = len(packet)

            if packet.haslayer(IP):
                src = capture.Source_ip(packet)
                dst = capture.Destination_ip(packet)
                chksum = packet[IP].chksum
                protocol_num = packet[IP].proto
                protocol = capture.Network_protocol(protocol_num)
                ttl = packet[IP].ttl
            elif packet.haslayer(IPv6):
                print("Ipv6")
                src = packet[IPv6].src
                dst = packet[IPv6].dst
                ttl = packet[IPv6].hlim
                chksum = "---"
                protocol_num = packet[IPv6].nh
                protocol = capture.Network_protocol(protocol_num)
            elif packet.haslayer(Ether):
                print("Mac")
                src = packet[Ether].src
                dst = packet[Ether].dst
                type_ = packet[Ether].type
                chksum = "---"
                protocol = capture.macadress_protocol(type_)
                ttl = "---"
            else:
                src = "Unknown"
                dst = "Unknown"
                chksum = "---"
                protocol = "Unknown"
                ttl = "---"

            raw_data = bytes(packet) if packet.haslayer(Raw) else b''
            scan_report = Scanner.Scan(packet) if hasattr(Scanner, 'Scan') else "Scanner module not available"
            info = f"TTL: {ttl}, Error in distribution: {str(e)}"

            self.root.after(0, self.insert, packet_id, time, src, dst, protocol,
                            chksum, total_length, info, color, raw_data, scan_report)

    def on_close(self):
        self.root.destroy()

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    app = PacketViewer()
  #  app.run()
