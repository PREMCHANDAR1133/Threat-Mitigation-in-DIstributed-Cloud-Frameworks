
from tkinter import *
import tkinter
import socket 
from threading import Thread 
from socketserver import ThreadingMixIn
from os import path
import pickle
import sys
import numpy as np

cloud = sys.argv[1]
cloud_port = int(sys.argv[2].strip())
print(cloud+" "+str(cloud_port))

mainGUI = tkinter.Tk()
mainGUI.title("Distributed Cloud Server "+cloud+" Started") #designing main screen
mainGUI.geometry("600x400")
running = True




def startDistributedCore():
    class CoreThread(Thread): 
 
        def __init__(self,ip,port): 
            Thread.__init__(self) 
            self.ip = ip 
            self.port = port 
            text.insert(END,'Request received from Client IP : '+ip+' with port no : '+str(port)+"\n") 
 
        def run(self):
            global details
            data = conn.recv(10000) #receive encrypted data
            dataset = pickle.loads(data) #convert binary data into enecrypted data
            request_type = dataset[0]
            if request_type == "request":
                user = dataset[1]
                file_operation = dataset[2]
                size = dataset[3]
                protocol = dataset[4]
                text.insert(END,"Request processed at Cloud Server => "+cloud+" using protocol =>"+protocol+" File Operation =>"+file_operation+" for user =>"+user+"\n")
                output = []
                output.append("Request processed at Cloud Server "+cloud+"\n")
                output = pickle.dumps(output)
                conn.send(output)            
            
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) 
    server.bind(('localhost', cloud_port))
    threads = []
    text.insert(END,"Distributed Cloud Server "+cloud+" Started\n\n")
    while running:
        server.listen(4)
        (conn, (ip,port)) = server.accept()
        newthread = CoreThread(ip,port) 
        newthread.start() 
        threads.append(newthread) 
    for t in threads:
        t.join()

def startCore():
    Thread(target=startDistributedCore).start()


gfont = ('times', 16, 'bold')
gtitle = Label(mainGUI, text="Distributed Cloud Server "+cloud+" Started")
gtitle.config(bg='darkviolet', fg='gold')    
gtitle.config(font=gfont)           
gtitle.config(height=3, width=55)       
gtitle.place(x=0,y=5)

gfont1 = ('times', 12, 'bold')

text=Text(mainGUI,height=28,width=130)
scroll=Scrollbar(text)
text.configure(yscrollcommand=scroll.set)
text.place(x=10,y=100)
text.config(font=gfont1)

startCore()

mainGUI.config(bg='sea green')
mainGUI.mainloop()


