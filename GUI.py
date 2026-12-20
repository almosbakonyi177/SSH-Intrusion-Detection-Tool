from tkinter import ttk
import tkinter as tk
from tkinter import filedialog
import detector


whiteIPs=set()
logPath=None

def importFile():
    global logPath

    logPath=filedialog.askopenfilename(title='Select the file', filetypes=[('txt files', '*.txt')])

    if logPath:
        filePathLabel.config(text=logPath)

def importWhiteIPs() -> None:
    path=filedialog.askopenfilename(title='Select the file', filetypes=[('txt files', '*.txt')])
    if path:
        global whiteIPs
        whiteIPs=detector.readWhiteIPs(path)



def mainTask():
    global logPath
    global whiteIPs

    if not logPath:
        filePathLabel.config(text='Error: No log file selected')
        return

    
    attempts_per_date = {}

    # Set because we don't want duplicates
    suspicious_ips=set()
    usernames_in_danger=set()

    attempts = detector.readFile(logPath)
    attempts = detector.filterWhiteIPs(attempts, whiteIPs)

    # Group the attempts by day
    for attempt in attempts:
        date = attempt.date
        attempts_per_date[date]=attempts_per_date.get(date, [])
        attempts_per_date[date].append(attempt)

    for date in attempts_per_date.keys():
        suspicious_burst = detector.checkBruteForce(attempts_per_date[date], date)
        suspicious_burst_text = [f"{date}:\t{ip} - Burst attack" for ip in suspicious_burst.keys()]
        suspicious_ips.update(suspicious_burst_text)

        successful_after_burst =detector.successfulLoginIPs(suspicious_burst, attempts_per_date[date])
        successful_after_burst_text = [f"{date}:\t{ip} - Successful login after burst" for ip in successful_after_burst]
        suspicious_ips.update(successful_after_burst_text)

        anomaly_IPs = detector.checkAnomalies(attempts_per_date[date], date, int(Anomaly_Threshold.get()) if Anomaly_Threshold.get() and Anomaly_Threshold.get().isdigit() else 20)
        suspicious_ips.update([f"{date}:\t{ip} - Above 95 percentile" for ip in anomaly_IPs])
        usernames_in_danger.update(detector.checkUsernames(attempts_per_date[date], 5, date))

    suspicious_ips=sorted(suspicious_ips)
    usernames_in_danger=sorted(usernames_in_danger)
    outputIPs.config(text="\n".join(suspicious_ips))
    outputUsernames.config(text="\n".join(usernames_in_danger))


window=tk.Tk()
window.geometry("750x750")
window.title('SSH Log Analyzer')

ttk.Style().configure("TLabel", font=('Consolas', 11))
ttk.Style().configure("TEntry", font=('Consolas', 11))
ttk.Style().configure("TButton", font=('Consolas', 11))

baseSettingsBar=ttk.Frame(window)

baseSettingsBar.pack(side='top', anchor='nw', pady=10, padx=10)

file_uploadButton=ttk.Button(baseSettingsBar, text='Import log text File', command=importFile)
file_uploadButton.pack(side='left')

WhiteIP_uploadButton=ttk.Button(baseSettingsBar, text='Import White IP List', command=importWhiteIPs)
WhiteIP_uploadButton.pack(side='left')

filePathLabel = ttk.Label(baseSettingsBar, text='')
filePathLabel.pack(side='right')

outputs=ttk.Frame(window)
outputs.pack(side='top', anchor='nw', pady=10, padx=10)

Anomaly_Threshold_Label=ttk.Label(outputs, text='Anomaly threshold:')
Anomaly_Threshold_Label.pack(side='top', anchor='nw', pady=(10, 0), padx=10)

Anomaly_Threshold=ttk.Entry(outputs)
Anomaly_Threshold.pack(side='top', anchor='nw', pady=5, padx=10)
Anomaly_Threshold.insert(0, "20")

searchButton=ttk.Button(outputs, text='Search', command=mainTask)
searchButton.pack(side='top', anchor='nw', pady=10, padx=10)

outputIP_Label=ttk.Label(outputs, text='Suspicious login attempts from these IPs:')
outputIP_Label.pack(side='top', anchor='nw', pady=(10, 0), padx=10)

outputIPs=ttk.Label(outputs, text='', justify='left', anchor='nw')
outputIPs.pack(side='top', anchor='nw', pady=5, padx=10)

outputUsernames_Label=ttk.Label(outputs, text='Usernames in danger:')
outputUsernames_Label.pack(side='top', anchor='nw', pady=(10, 0), padx=10)

outputUsernames=ttk.Label(outputs, text='', justify='left', anchor='nw')
outputUsernames.pack(side='top', anchor='nw', pady=5, padx=10)

window.mainloop()