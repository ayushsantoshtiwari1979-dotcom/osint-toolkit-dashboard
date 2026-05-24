from flask import Flask, render_template, request, redirect, url_for
import socket
import whois
import requests

from flask import send_file
from reportlab.pdfgen import canvas

app = Flask(__name__)

@app.route('/login', methods=['GET', 'POST'])

def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        if username == 'admin' and password == 'admin123':

            return redirect(url_for('index'))

    return render_template('login.html')

@app.route('/dashboard', methods=['GET', 'POST'])
def index():
    result = {}

    if request.method == 'POST':
        domain = request.form['domain']

        try:
            w = whois.whois(domain)

            result['whois'] = {
                'domain_name': w.domain_name,
                'registrar': w.registrar,
                'creation_date': str(w.creation_date),
                'expiration_date': str(w.expiration_date)
            }

        except:
            result['whois'] = 'WHOIS lookup failed'

        try:
            ip = socket.gethostbyname(domain)
            result['ip'] = ip

        except:
            result['ip'] = 'IP lookup failed'

        try:
            headers = requests.get(f'https://{domain}').headers
            result['headers'] = dict(headers)
            
            # Vulnerability Scan

            security_headers = ['X-Frame-Options',
            'Content-Security-Policy',
            'Strict-Transport-Security',
            'X-Content-Type-Options'
            ]

            missing_headers = []
            
            for header in security_headers:
                 if header not in headers:
                      missing_headers.append(header)

            result['vulnerabilities'] = missing_headers

        except:
            result['headers'] = 'Header lookup failed'

        try:
            ipinfo = requests.get(f'https://ipinfo.io/{result["ip"]}/json').json()
            result['ipinfo'] = ipinfo

        except:
            result['ipinfo'] = 'IP info failed'

        subdomains = ['www', 'mail', 'blog', 'api', 'dev']
        found = []

        for sub in subdomains:
            url = f'{sub}.{domain}'

            try:
                socket.gethostbyname(url)
                found.append(url)

            except:
                pass

        result['subdomains'] = found

    return render_template('index.html', result=result)

@app.route('/download')

def download_pdf():

    pdf_path = "report.pdf"

    c = canvas.Canvas(pdf_path)

    c.setFont("Helvetica-Bold", 20)
    c.drawString(180, 800, "OSINT Scan Report")

    c.setFont("Helvetica", 12)

    c.drawString(50, 750, "Generated from OSINT Toolkit Dashboard")

    c.drawString(50, 700, "This report contains reconnaissance scan data.")

    c.drawString(50, 650, "Project By: Ayush Tiwari")

    c.save()

    return send_file(pdf_path, as_attachment=True)

if __name__ == '__main__':
    app.run(debug=True)
    