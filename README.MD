```
  _     ____  ____ ___  _ ____  _____ ____ ____  _
 / \   /  _ \/_   \\  \///  __\/  __//   _Y  _ \/ \  /|
 | |   | / \| /   / \  / |  \/||  \  |  / | / \|| |\ ||
 | |_/\| |-||/   /_ / /  |    /|  /_ |  \_| \_/|| | \||
 \____/\_/ \|\____//_/   \_/\_\\____\\____|____/\_/  \|

```

# Usage

`./lazyrecon.sh -d domain.com`

To exclude particular subdomains:

`./lazyrecon.sh -d domain.com -e excluded.domain.com,other.domain.com`

Each entry excludes exactly that host. To exclude everything below a host as well, add a quoted wildcard:

`./lazyrecon.sh -d domain.com -e 'excluded.domain.com,*.excluded.domain.com'`

# About

LazyRecon is a script written in Bash, it is intended to automate some tedious tasks of reconnaissance and information gathering.
This tool allows you to gather some information that should help you identify what to do next and where to look.


# Main Features 
- Create a dated folder with recon notes
- Grab subdomains using:

      * Sublist3r, certspotter and cert.sh
      * Dns bruteforcing using massdns
      
- Find any CNAME records pointing to unused cloud services like aws
- Probe for live hosts over ports 80/443
- Grab a screenshots of responsive hosts 
- Scrape wayback for data:

      * Extract javascript files
      * Build custom parameter wordlist, ready to be loaded later into Burp intruder or any other tool
      * Extract any urls with .jsp, .php or .aspx and store them for further inspection
      
- Perform nmap on specific ports 
- Get dns information about every subdomain
- Perform dirsearch for all subdomains 
- Generate a HTML report with output from the tools above
- Improved reporting and less output while doing the work
- Dark mode for html reports


# New features
- Directory search module is now MULTITHREADED (up to 10 subdomains scanned at a time)
- Enhanced html reports with the ability to search for strings, endpoints, reponse sizes or status codes
- Subdomain exclusion by using option `-e` like this: `-e excluded.domain.com,other.domain.com`

# DEMO
![cli output](https://github.com/plenumlab/lazyrecon/raw/dev/upgrade/recon.gif)
=================================================================================
![report demo](https://github.com/plenumlab/lazyrecon/raw/dev/upgrade/report.gif)


# Installation & Requirements
LazyRecon runs on macOS and Linux. It expects the tools below in `~/tools` or on your `PATH`. The old [bbht](https://github.com/nahamsec/bbht) install script is out of date, so install them as follows.

**1. System packages**

macOS, with [Homebrew](https://brew.sh):

```
brew install go jq nmap python@3.13
brew install --cask google-chrome
```

Debian or Ubuntu (also install Chrome or Chromium, and Go 1.26 or later from https://go.dev/dl/):

```
sudo apt-get install -y git build-essential jq nmap dnsutils python3 python3-venv
```

**2. Go tools**

```
go install github.com/sensepost/gowitness@latest
go install github.com/tomnomnom/httprobe@latest
go install github.com/tomnomnom/unfurl@latest
go install github.com/tomnomnom/waybackurls@latest
echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.bash_profile
```

**3. Tools in `~/tools`**

```
mkdir -p ~/tools && cd ~/tools
git clone https://github.com/maurosoria/dirsearch.git
git clone https://github.com/aboul3la/Sublist3r.git
git clone https://github.com/blechschmidt/massdns.git
git clone --depth 1 https://github.com/danielmiessler/SecLists.git
```

Build massdns with `make -C massdns` on Linux, or `make -C massdns nolinux` on macOS.

Remove wordlist entries that are not valid host names (each part between dots must be 1 to 63 characters):

```
cd ~/tools/SecLists/Discovery/DNS
LC_ALL=C grep -E '^[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*$' dns-Jhaddix.txt > clean-jhaddix-dns.txt
```

**4. Python packages**

dirsearch needs Python 3.11 or later, and Sublist3r is reported to crash on 3.14, so use 3.11 to 3.13. If Sublist3r fails, LazyRecon carries on with its other sources.

```
cd ~/tools
python3.13 -m venv venv
source venv/bin/activate
pip install -r dirsearch/requirements.txt -r Sublist3r/requirements.txt
```

Use your own version in place of `python3.13` if it differs. LazyRecon turns this environment on by itself. If yours is somewhere else, change `venvPath` at the top of `lazyrecon.sh`.

### System Requirements
- Recommended to run on vps with 1VCPU and 2GB ram.



# Authors and Thanks
This script makes use of tools developped by the following people
- [Tom Hudson - Tomonomnom](https://github.com/tomnomnom)
- [Ahmed Aboul-Ela - Aboul3la](https://github.com/aboul3la)
- [B. Blechschmidt - Blechschmidt](https://github.com/blechschmidt)
- [Thomas D. - Maaaaz](https://github.com/maaaaz)
- [Daniel Miessler - Danielmiessler](https://github.com/danielmiessler)


# TO DO
- Report only mode to generate reports for old dirsearch data






**Warning:** This code was originally created for personal use, it generates a substantial amount of traffic, please use with caution. 


