"""
CryptoVault - Main Interactive Terminal UI
"""

import sys
import os
import time
import getpass
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.align import Align
from rich.text import Text
from rich.rule import Rule
from rich import box

from core.encryption import (
    aes_encrypt, aes_decrypt,
    rsa_generate_keypair, rsa_encrypt, rsa_decrypt,
    caesar_encrypt, caesar_decrypt,
    vigenere_encrypt, vigenere_decrypt,
    base64_encrypt, base64_decrypt,
    xor_encrypt, xor_decrypt,
    rot13
)
from utils.hashing import hash_sha256, hash_sha512, hash_md5, hmac_sha256

console = Console()

# ─── Color shortcuts ───
C_ACCENT = "bold green"
C_WARN   = "bold yellow"
C_ERROR  = "bold red"
C_INFO   = "dim white"
C_RESULT = "bold magenta"

# ─── Simple input helpers (bypass Rich Prompt bugs) ───

def ask(prompt_text, password=False):
    """Simple input that always works in any terminal."""
    console.print(f"[bold yellow]{prompt_text}:[/bold yellow] ", end="")
    if password:
        try:
            return getpass.getpass("")
        except Exception:
            return input()
    return input()

def ask_choice(prompt_text, choices):
    """Ask for a choice and keep asking until valid."""
    while True:
        console.print(f"[bold cyan]{prompt_text} ({'/'.join(choices)})[/bold cyan]: ", end="")
        val = input().strip()
        if val in choices:
            return val
        console.print(f"[{C_ERROR}]Please enter one of: {', '.join(choices)}[/{C_ERROR}]")

def pause():
    console.print("\n[dim]Press Enter to return to main menu...[/dim]", end="")
    input()

# ─── Banner ───

BANNER = r"""
  ██████╗██████╗ ██╗   ██╗██████╗ ████████╗ ██████╗ ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗
 ██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔═══██╗██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝
 ██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║   ██║██║   ██║███████║██║   ██║██║     ██║
 ██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║   ██║╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║
 ╚██████╗██║  ██║   ██║   ██║        ██║   ╚██████╔╝ ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║
  ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝    ╚═════╝   ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝
"""

def show_banner():
    os.system("clear")
    console.print(Align.center(Text(BANNER, style="bold cyan")))
    console.print(Align.center(Text("🔐  Message Encryption & Decryption Tool  🔐", style="bold white on dark_blue")))
    console.print(Align.center(Text("Built for Kali Linux  |  Cybersecurity Portfolio", style="dim cyan")))
    console.print()

# ─── Algorithm menu ───

ALGORITHMS = {
    "1": ("AES-256",   "🛡️",  "Military-grade symmetric encryption (password required)"),
    "2": ("RSA-2048",  "🔑",  "Asymmetric public/private key encryption"),
    "3": ("Caesar",    "🏛️",  "Classic shift cipher (shift 1–25)"),
    "4": ("Vigenère",  "📜",  "Polyalphabetic cipher (keyword required)"),
    "5": ("Base64",    "📦",  "Encoding/decoding (not true encryption)"),
    "6": ("XOR",       "⚡",  "XOR cipher with key"),
    "7": ("ROT13",     "🔄",  "Rotate letters by 13 positions"),
}

def show_algo_menu():
    table = Table(
        title="[bold cyan]── Choose Algorithm ──[/bold cyan]",
        box=box.DOUBLE_EDGE, border_style="cyan",
        header_style="bold white on dark_blue",
        show_lines=True, min_width=68
    )
    table.add_column("#",          style="bold yellow", width=4,  justify="center")
    table.add_column("",           width=4,  justify="center")
    table.add_column("Algorithm",  style="bold cyan", width=12)
    table.add_column("Description",style="dim white")
    for k, (name, icon, desc) in ALGORITHMS.items():
        table.add_row(k, icon, name, desc)
    console.print()
    console.print(Align.center(table))
    console.print()

def show_main_menu():
    table = Table(
        title="[bold cyan]── Main Menu ──[/bold cyan]",
        box=box.ROUNDED, border_style="bright_blue",
        header_style="bold white on dark_blue",
        show_lines=True, min_width=60
    )
    table.add_column("#",      style="bold yellow", width=4, justify="center")
    table.add_column("",       width=4, justify="center")
    table.add_column("Action", style="bold green", width=20)
    table.add_column("Details",style="dim white")
    rows = [
        ("1","🔒","Encrypt Message",   "Encrypt text with any algorithm"),
        ("2","🔓","Decrypt Message",   "Decrypt ciphertext to plaintext"),
        ("3","#️⃣", "Hash Generator",   "SHA-256 / SHA-512 / MD5 / HMAC"),
        ("4","🔑","RSA Key Generator", "Generate RSA-2048 key pair"),
        ("5","📁","File Encryption",   "Encrypt or decrypt a file"),
        ("6","📊","Algorithm Info",    "Learn about each cipher"),
        ("7","❌","Exit",              "Quit CryptoVault"),
    ]
    for r in rows:
        table.add_row(*r)
    console.print()
    console.print(Align.center(table))
    console.print()

# ─── Encrypt ───

def do_encrypt():
    console.print(Rule("[bold cyan]🔒 Encrypt Message[/bold cyan]", style="cyan"))
    show_algo_menu()
    choice = ask_choice("Select algorithm", list(ALGORITHMS.keys()))
    algo_name, icon, _ = ALGORITHMS[choice]
    console.print(f"\n[{C_ACCENT}]Selected:[/{C_ACCENT}] {icon}  {algo_name}\n")

    message = ask("Enter message to encrypt")
    if not message:
        console.print(f"[{C_ERROR}]No message entered.[/{C_ERROR}]")
        return

    result = None
    try:
        if choice == "1":      # AES-256
            password = ask("Enter password", password=True)
            confirm  = ask("Confirm password", password=True)
            if password != confirm:
                console.print(f"\n[{C_ERROR}]❌ Passwords do not match![/{C_ERROR}]")
                return
            result = aes_encrypt(message, password)

        elif choice == "2":    # RSA
            console.print(f"[{C_WARN}]Paste RSA Public Key (PEM). Type END on a new line when done.[/{C_WARN}]")
            lines = []
            while True:
                line = input()
                if line.strip() == "END":
                    break
                lines.append(line)
            pub_key = "\n".join(lines)
            result = rsa_encrypt(message, pub_key)

        elif choice == "3":    # Caesar
            shift_str = ask("Enter shift (1-25) [default 13]")
            shift = int(shift_str) if shift_str.strip().isdigit() else 13
            result = caesar_encrypt(message, shift)
            console.print(f"[{C_INFO}]Shift used: {shift}[/{C_INFO}]")

        elif choice == "4":    # Vigenère
            key = ask("Enter keyword")
            result = vigenere_encrypt(message, key)

        elif choice == "5":    # Base64
            result = base64_encrypt(message)

        elif choice == "6":    # XOR
            key = ask("Enter XOR key")
            result = xor_encrypt(message, key)

        elif choice == "7":    # ROT13
            result = rot13(message)

    except Exception as e:
        console.print(f"\n[{C_ERROR}]❌ Encryption failed: {e}[/{C_ERROR}]")
        return

    if result:
        console.print()
        console.print(Panel(
            f"[bold magenta]{result}[/bold magenta]",
            title=f"[bold green]✅ Encrypted Output — {algo_name}[/bold green]",
            border_style="green", padding=(1, 2)
        ))
        digest = hash_sha256(result)
        console.print(f"[{C_INFO}]SHA-256 fingerprint: {digest[:32]}...[/{C_INFO}]")
        console.print()

# ─── Decrypt ───

def do_decrypt():
    console.print(Rule("[bold cyan]🔓 Decrypt Message[/bold cyan]", style="cyan"))
    show_algo_menu()
    choice = ask_choice("Select algorithm used for encryption", list(ALGORITHMS.keys()))
    algo_name, icon, _ = ALGORITHMS[choice]
    console.print(f"\n[{C_ACCENT}]Selected:[/{C_ACCENT}] {icon}  {algo_name}\n")

    ciphertext = ask("Paste the encrypted text")
    if not ciphertext:
        console.print(f"[{C_ERROR}]No ciphertext entered.[/{C_ERROR}]")
        return

    result = None
    try:
        if choice == "1":      # AES-256
            password = ask("Enter password", password=True)
            result = aes_decrypt(ciphertext, password)

        elif choice == "2":    # RSA
            console.print(f"[{C_WARN}]Paste RSA Private Key (PEM). Type END on a new line when done.[/{C_WARN}]")
            lines = []
            while True:
                line = input()
                if line.strip() == "END":
                    break
                lines.append(line)
            priv_key = "\n".join(lines)
            result = rsa_decrypt(ciphertext, priv_key)

        elif choice == "3":    # Caesar
            shift_str = ask("Enter shift used (1-25) [default 13]")
            shift = int(shift_str) if shift_str.strip().isdigit() else 13
            result = caesar_decrypt(ciphertext, shift)

        elif choice == "4":    # Vigenère
            key = ask("Enter keyword")
            result = vigenere_decrypt(ciphertext, key)

        elif choice == "5":    # Base64
            result = base64_decrypt(ciphertext)

        elif choice == "6":    # XOR
            key = ask("Enter XOR key")
            result = xor_decrypt(ciphertext, key)

        elif choice == "7":    # ROT13
            result = rot13(ciphertext)

    except Exception as e:
        console.print(f"\n[{C_ERROR}]❌ Decryption failed: {e}[/{C_ERROR}]")
        console.print(f"[{C_INFO}]Hint: Wrong algorithm or key? Check and try again.[/{C_INFO}]")
        return

    if result is not None:
        console.print()
        console.print(Panel(
            f"[bold white]{result}[/bold white]",
            title="[bold green]✅ Decrypted Message[/bold green]",
            border_style="green", padding=(1, 2)
        ))
        console.print()

# ─── Hash ───

HASH_ALGOS = {
    "1": "SHA-256",
    "2": "SHA-512",
    "3": "MD5",
    "4": "HMAC-SHA256",
}

def do_hash():
    console.print(Rule("[bold cyan]#️⃣  Hash Generator[/bold cyan]", style="cyan"))
    console.print()
    for k, v in HASH_ALGOS.items():
        console.print(f"  [{C_ACCENT}]{k}[/{C_ACCENT}]  {v}")
    console.print()
    choice = ask_choice("Select hash algorithm", list(HASH_ALGOS.keys()))
    name = HASH_ALGOS[choice]
    text = ask(f"Enter text to hash")

    secret = None
    if choice == "4":
        secret = ask("Enter HMAC secret key", password=True)

    try:
        if choice == "1":   digest = hash_sha256(text)
        elif choice == "2": digest = hash_sha512(text)
        elif choice == "3": digest = hash_md5(text)
        elif choice == "4": digest = hmac_sha256(text, secret)

        console.print()
        console.print(Panel(
            f"[bold cyan]Algorithm:[/bold cyan] {name}\n"
            f"[bold cyan]Input    :[/bold cyan] {text[:80]}\n"
            f"[bold cyan]Hash     :[/bold cyan] [bold magenta]{digest}[/bold magenta]",
            title="[bold green]✅ Hash Result[/bold green]",
            border_style="green", padding=(1, 2)
        ))
    except Exception as e:
        console.print(f"[{C_ERROR}]Error: {e}[/{C_ERROR}]")
    console.print()

# ─── RSA Key Generator ───

def do_rsa_keygen():
    console.print(Rule("[bold cyan]🔑 RSA-2048 Key Generator[/bold cyan]", style="cyan"))
    console.print(f"[{C_INFO}]Generating 2048-bit RSA key pair...[/{C_INFO}]\n")

    with Progress(SpinnerColumn(), TextColumn("[bold cyan]Generating RSA keys..."), transient=True) as p:
        p.add_task("", total=None)
        private_pem, public_pem = rsa_generate_keypair()
        time.sleep(0.8)

    console.print(Panel(
        f"[bold green]{public_pem}[/bold green]",
        title="[bold blue]🔑 Public Key (share for encryption)[/bold blue]",
        border_style="blue", padding=(0,1)
    ))
    console.print(Panel(
        f"[bold red]{private_pem}[/bold red]",
        title="[bold red]🔒 Private Key (KEEP SECRET)[/bold red]",
        border_style="red", padding=(0,1)
    ))

    save = ask_choice("Save keys to files? (yes/no)", ["yes","no"])
    if save == "yes":
        prefix = ask("File prefix [default: rsa_key]")
        if not prefix.strip():
            prefix = "rsa_key"
        with open(f"{prefix}_public.pem", "w") as f: f.write(public_pem)
        with open(f"{prefix}_private.pem", "w") as f: f.write(private_pem)
        os.chmod(f"{prefix}_private.pem", 0o600)
        console.print(f"\n[{C_ACCENT}]✅ Saved:[/{C_ACCENT}] {prefix}_public.pem + {prefix}_private.pem (chmod 600)")
    console.print()

# ─── File Encryption ───

def do_file_crypto():
    from utils.file_crypto import encrypt_file, decrypt_file
    console.print(Rule("[bold cyan]📁 File Encryption (AES-256)[/bold cyan]", style="cyan"))

    op = ask_choice("Operation (encrypt/decrypt)", ["encrypt", "decrypt"])
    input_path = ask("Input file path")

    if not os.path.exists(input_path):
        console.print(f"[{C_ERROR}]❌ File not found: {input_path}[/{C_ERROR}]")
        return

    default_out = input_path + ".enc" if op == "encrypt" else input_path.replace(".enc", ".dec")
    out_prompt = ask(f"Output file path [default: {default_out}]")
    output_path = out_prompt.strip() if out_prompt.strip() else default_out
    password = ask("AES password", password=True)

    console.print(f"[{C_INFO}]{op.capitalize()}ing file...[/{C_INFO}]")
    res = encrypt_file(input_path, output_path, password) if op == "encrypt" else decrypt_file(input_path, output_path, password)

    if res["success"]:
        console.print(Panel(
            f"[bold green]✅ {op.capitalize()}ion complete![/bold green]\n"
            f"[cyan]Output:[/cyan] {res['output_path']}\n"
            f"[cyan]Size:  [/cyan] {res.get('output_size','?')} bytes",
            border_style="green", padding=(1,2)
        ))
    else:
        console.print(f"[{C_ERROR}]❌ Failed: {res['error']}[/{C_ERROR}]")
    console.print()

# ─── Algorithm Info ───

INFO = [
    ("🛡️  AES-256",    "CBC mode + PBKDF2 (100k iterations). Used by governments worldwide.\nStrength: ★★★★★  |  Key: password"),
    ("🔑 RSA-2048",    "Asymmetric — encrypt with public key, decrypt with private key.\nStrength: ★★★★★  |  Key: PEM key pair"),
    ("🏛️  Caesar",     "Shifts each letter by a fixed amount. Only 25 possible keys.\nStrength: ★☆☆☆☆  |  Key: number 1–25"),
    ("📜 Vigenère",    "Keyword-based polyalphabetic substitution. Stronger than Caesar.\nStrength: ★★☆☆☆  |  Key: keyword"),
    ("📦 Base64",      "Not encryption — binary-to-text encoding. Trivially reversed.\nStrength: ☆☆☆☆☆  |  Key: none"),
    ("⚡ XOR",         "Bitwise XOR with repeating key. Weak with short keys.\nStrength: ★★☆☆☆  |  Key: text key"),
    ("🔄 ROT13",       "Fixed shift of 13. Encode and decode are the same operation.\nStrength: ☆☆☆☆☆  |  Key: none"),
]

def do_algo_info():
    console.print(Rule("[bold cyan]📊 Algorithm Information[/bold cyan]", style="cyan"))
    console.print()
    for title, desc in INFO:
        console.print(Panel(
            f"[dim white]{desc}[/dim white]",
            title=f"[bold cyan]{title}[/bold cyan]",
            border_style="cyan", padding=(0,2)
        ))
    console.print()

# ─── Main Loop ───

def main():
    show_banner()

    while True:
        show_main_menu()
        choice = ask_choice("Choose an option", ["1","2","3","4","5","6","7"])
        console.print()

        if   choice == "1": do_encrypt()
        elif choice == "2": do_decrypt()
        elif choice == "3": do_hash()
        elif choice == "4": do_rsa_keygen()
        elif choice == "5": do_file_crypto()
        elif choice == "6": do_algo_info()
        elif choice == "7":
            console.print(Panel(
                Align.center(Text("👋  Thanks for using CryptoVault!\n🔐  Stay secure, stay ethical.", style="bold cyan")),
                border_style="cyan", padding=(1,4)
            ))
            sys.exit(0)

        pause()
        show_banner()

if __name__ == "__main__":
    main()
