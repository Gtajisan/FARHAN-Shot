#!/usr/bin/env python3
import os
import time
from colors import *

def clear_screen():
    os.system('clear' if os.name != 'nt' else 'cls')

def show_banner():
    clear_screen()
    banner = f"""
{light_cyan}    ███████╗ █████╗ ██████╗ ██╗  ██╗ █████╗ ███╗   ██╗{reset}
{light_cyan}    ██╔════╝██╔══██╗██╔══██╗██║  ██║██╔══██╗████╗  ██║{reset}
{cyan}    █████╗  ███████║██████╔╝███████║███████║██╔██╗ ██║{reset}
{cyan}    ██╔══╝  ██╔══██║██╔══██╗██╔══██║██╔══██║██║╚██╗██║{reset}
{blue}    ██║     ██║  ██║██║  ██║██║  ██║██║  ██║██║ ╚████║{reset}
{blue}    ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝{reset}
{green}              ███████╗██╗  ██╗ ██████╗ ████████╗{reset}
{green}              ██╔════╝██║  ██║██╔═══██╗╚══██╔══╝{reset}
{light_green}              ███████╗███████║██║   ██║   ██║{reset}   
{light_green}              ╚════██║██╔══██║██║   ██║   ██║{reset}   
{yellow}              ███████║██║  ██║╚██████╔╝   ██║{reset}   
{yellow}              ╚══════╝╚═╝  ╚═╝ ╚═════╝    ╚═╝{reset}

{light_gray}    ════════════════════════════════════════════════════════{reset}
{magenta}    ▶{reset} {white}Version:{reset} {green}2.0.2 Enhanced Edition{reset}
{magenta}    ▶{reset} {white}Core Engine:{reset} {cyan}OneShot 0.0.2 © 2017 rofl0r{reset}
{magenta}    ▶{reset} {white}Modified By:{reset} {light_cyan}FARHAN{reset}
{magenta}    ▶{reset} {white}Repository:{reset} {light_blue}github.com/Gtajisan{reset}
{light_gray}    ════════════════════════════════════════════════════════{reset}
{red}    [{white}!{red}]{reset} {yellow}WiFi Security Assessment Tool - Use Ethically & Legally{reset}
{light_gray}    ════════════════════════════════════════════════════════{reset}
"""
    print(banner)

def show_demo_info():
    info_text = f"""
{cyan}╔═══════════════════════════════════════════════════════════════╗{reset}
{cyan}║{reset}                   {yellow}DEMO MODE - REPLIT VERSION{reset}                    {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}║{reset}  {white}This is a demonstration version running on Replit.{reset}        {cyan}║{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}║{reset}  {green}✓{reset} {white}Enhanced WiFi WPS PIN Attack Tool{reset}                        {cyan}║{reset}
{cyan}║{reset}  {green}✓{reset} {white}Improved Pixie Dust Attack Algorithm{reset}                     {cyan}║{reset}
{cyan}║{reset}  {green}✓{reset} {white}Better NULL PIN Detection & Handling{reset}                     {cyan}║{reset}
{cyan}║{reset}  {green}✓{reset} {white}Adaptive Timeout for Long-Distance Attacks{reset}               {cyan}║{reset}
{cyan}║{reset}  {green}✓{reset} {white}300+ Vulnerable Router Models in Database{reset}                {cyan}║{reset}
{cyan}║{reset}  {green}✓{reset} {white}Optimized Code Structure & Performance{reset}                   {cyan}║{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                    {yellow}FULL VERSION REQUIREMENTS{reset}                   {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}║{reset}  {red}►{reset} {white}Linux-based OS (Kali Linux, ParrotOS, etc.){reset}               {cyan}║{reset}
{cyan}║{reset}  {red}►{reset} {white}Root/Sudo privileges{reset}                                      {cyan}║{reset}
{cyan}║{reset}  {red}►{reset} {white}WiFi adapter with monitor mode support{reset}                    {cyan}║{reset}
{cyan}║{reset}  {red}►{reset} {white}Required tools: wpa_supplicant, pixiewps{reset}                  {cyan}║{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                       {yellow}INSTALLATION{reset}                            {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}║{reset}  {light_blue}git clone https://github.com/Gtajisan/FARHAN-Shot.git{reset}   {cyan}║{reset}
{cyan}║{reset}  {light_blue}cd FARHAN-Shot{reset}                                           {cyan}║{reset}
{cyan}║{reset}  {light_blue}chmod +x installer.sh{reset}                                    {cyan}║{reset}
{cyan}║{reset}  {light_blue}sudo ./installer.sh{reset}                                      {cyan}║{reset}
{cyan}║{reset}  {light_blue}python3 main.py -i wlan0 -K{reset}                              {cyan}║{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                        {yellow}KEY FEATURES{reset}                            {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}║{reset}  {green}[1]{reset} {white}Pixie Dust Attack{reset}        - Exploit weak randomness      {cyan}║{reset}
{cyan}║{reset}  {green}[2]{reset} {white}PIN Bruteforce{reset}            - Smart PIN generation         {cyan}║{reset}
{cyan}║{reset}  {green}[3]{reset} {white}NULL PIN Detection{reset}        - Automatic empty PIN test     {cyan}║{reset}
{cyan}║{reset}  {green}[4]{reset} {white}Router Database{reset}           - 300+ vulnerable models       {cyan}║{reset}
{cyan}║{reset}  {green}[5]{reset} {white}Session Management{reset}        - Save & resume attacks        {cyan}║{reset}
{cyan}║{reset}  {green}[6]{reset} {white}Auto WPS Detection{reset}        - Find WPS-enabled networks    {cyan}║{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                     {yellow}ENHANCED FEATURES v2.0.2{reset}                  {cyan}║{reset}
{cyan}╠═══════════════════════════════════════════════════════════════╣{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Improved Pixie Dust success rate with force mode{reset}        {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Better handling of long-distance WiFi attacks{reset}           {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Enhanced NULL PIN detection and verification{reset}            {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Adaptive delay system for rate-limited APs{reset}              {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Expanded vulnerable router database (300+ models){reset}        {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Better error handling and session recovery{reset}              {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Modern UI with gradient color scheme{reset}                    {cyan}║{reset}
{cyan}║{reset}  {magenta}★{reset} {white}Optimized code structure for better performance{reset}         {cyan}║{reset}
{cyan}║{reset}                                                               {cyan}║{reset}
{cyan}╚═══════════════════════════════════════════════════════════════╝{reset}

{yellow}Press Ctrl+C to view code structure or wait to see example usage...{reset}
"""
    print(info_text)

def show_example_usage():
    time.sleep(2)
    clear_screen()
    show_banner()
    
    print(f"\n{cyan}╔═══════════════════════════════════════════════════════════════╗{reset}")
    print(f"{cyan}║{reset}                    {yellow}EXAMPLE ATTACK SCENARIOS{reset}                     {cyan}║{reset}")
    print(f"{cyan}╚═══════════════════════════════════════════════════════════════╝{reset}\n")
    
    examples = [
        {
            "title": "Pixie Dust Attack",
            "cmd": "python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K",
            "desc": "Fast attack exploiting weak WPS implementation"
        },
        {
            "title": "Pixie Dust with Force Mode",
            "cmd": "python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -K -F",
            "desc": "Bruteforce full range if standard Pixie Dust fails"
        },
        {
            "title": "Smart PIN Bruteforce",
            "cmd": "python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B",
            "desc": "Intelligent PIN attack with delay management"
        },
        {
            "title": "Auto-Scan & Attack",
            "cmd": "python3 main.py -i wlan0 -K -l",
            "desc": "Scan and attack vulnerable networks in loop"
        },
        {
            "title": "Custom PIN Attack",
            "cmd": "python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -p 12345670",
            "desc": "Test specific PIN on target network"
        },
        {
            "title": "Delayed Bruteforce",
            "cmd": "python3 main.py -i wlan0 -b AA:BB:CC:DD:EE:FF -B -d 3",
            "desc": "3-second delay between attempts (avoid detection)"
        }
    ]
    
    for i, ex in enumerate(examples, 1):
        print(f"{green}[{i}]{reset} {yellow}{ex['title']}{reset}")
        print(f"    {cyan}Command:{reset} {light_blue}{ex['cmd']}{reset}")
        print(f"    {cyan}Purpose:{reset} {white}{ex['desc']}{reset}\n")
    
    print(f"\n{cyan}╔═══════════════════════════════════════════════════════════════╗{reset}")
    print(f"{cyan}║{reset}                      {yellow}FILE STRUCTURE{reset}                          {cyan}║{reset}")
    print(f"{cyan}╚═══════════════════════════════════════════════════════════════╝{reset}\n")
    
    files = [
        ("main.py", "Core attack engine with WPS exploitation"),
        ("colors.py", "Enhanced color schemes for UI"),
        ("vulnwsc.txt", "Database of 300+ vulnerable router models"),
        ("installer.sh", "Automated dependency installer"),
        ("setup.py", "Python package setup configuration"),
    ]
    
    for filename, desc in files:
        print(f"{green}►{reset} {light_cyan}{filename:20}{reset} - {white}{desc}{reset}")
    
    print(f"\n{yellow}{'='*65}{reset}")
    print(f"{red}[!]{reset} {white}Legal Notice:{reset} {yellow}Use this tool only on networks you own or{reset}")
    print(f"    {yellow}have explicit permission to test. Unauthorized access is illegal.{reset}")
    print(f"{yellow}{'='*65}{reset}\n")

def main():
    try:
        show_banner()
        show_demo_info()
        time.sleep(5)
        show_example_usage()
        
        print(f"\n{green}[✓]{reset} {white}Demo completed! Check the files to see the enhanced code.{reset}")
        print(f"{cyan}[i]{reset} {white}For full functionality, deploy on a Linux system with WiFi adapter.{reset}\n")
        
    except KeyboardInterrupt:
        print(f"\n\n{yellow}[!]{reset} {white}Demo interrupted. Here's the file structure:{reset}\n")
        show_example_usage()

if __name__ == "__main__":
    main()
