import tkinter
from tkinter import *
import math
import random
from threading import Thread 
from collections import defaultdict
from tkinter import ttk
import matplotlib.pyplot as plt
import numpy as np
import time
from tkinter import filedialog
import pandas as pd
import numpy as np
from sklearn.metrics import accuracy_score, recall_score, precision_score, f1_score
import seaborn as sns
from sklearn.metrics import confusion_matrix, roc_curve, roc_auc_score
import pickle
import socket

from sklearn.preprocessing import StandardScaler
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn import svm
from sklearn.ensemble import RandomForestClassifier
from sklearn.naive_bayes import GaussianNB
import random

global iot, labels, iot_x, iot_y, text, canvas, iot_list, root, num_nodes, tf1, nodes, cloud1, cloud2, cloud3, running
global cloud1_x, cloud1_y, cloud2_x, cloud2_y, cloud3_x, cloud3_y, scaler, rf_cls, label_encoder
option = 0
class_labels = ['Normal', 'Threat Detected']
normal = 0
threat = 1

#function to calculate all metrics
def calculateMetrics(algorithm, y_test, predict):
    a = (accuracy_score(y_test,predict)*100)
    p = (precision_score(y_test, predict,average='macro') * 100)
    r = (recall_score(y_test, predict,average='macro') * 100)
    f = (f1_score(y_test, predict,average='macro') * 100)
    a = round(a, 3)
    p = round(p, 3)
    r = round(r, 3)
    f = round(f, 3)
    text.insert(END,"AI "+algorithm+" Accuracy: "+str(a)+"\n")
    text.insert(END,"AI "+algorithm+" Precision: "+str(p)+"\n")
    text.insert(END,"AI "+algorithm+" Recall     : "+str(r)+"\n")
    text.insert(END,"AI "+algorithm+" FScore   : "+str(f)+"\n\n")
    return algorithm

def trainML():
    text.delete('1.0', END)
    global scaler, label_encoder, rf_cls, class_labels
    dataset = pd.read_csv("Dataset/cloud_threat_dataset.csv", usecols=['user_id','num_connections','protocol','connection_duration','num_file_ops','login_frequency',
                                                                       'session_duration',  'resource_usage_cpu','data_accessed_size','is_threat'])
    label_encoder = []
    columns = dataset.columns
    types = dataset.dtypes.values
    for j in range(len(types)):
        name = types[j]
        if name == 'object': #finding column with object type
            le = LabelEncoder()
            dataset[columns[j]] = pd.Series(le.fit_transform(dataset[columns[j]].astype(str)))#encode all str columns to numeric
            label_encoder.append([columns[j], le])
    Y = dataset['is_threat'].ravel()
    Y = Y.astype('int')
    dataset.drop(['is_threat'], axis = 1,inplace=True)
    #extracting X & Y training features and then normalizing extracted features
    X = dataset.values
    scaler = StandardScaler()
    X = scaler.fit_transform(X)#normalize features
    X_train, X_test, y_train, y_test = train_test_split(X, Y, test_size=0.2)
    data = np.load("model/data.npy", allow_pickle=True)
    X_train, X_test, y_train, y_test = data

    nb_cls = GaussianNB()
    nb_cls.fit(X_train, y_train)
    predict = nb_cls.predict(X_test)
    calculateMetrics("Naive Bayes", y_test, predict)

    svm_cls = svm.SVC()
    svm_cls.fit(X_train, y_train)
    predict = svm_cls.predict(X_test)
    calculateMetrics("SVM", y_test, predict)

    rf_cls = RandomForestClassifier()
    rf_cls.fit(X_train, y_train)
    predict = rf_cls.predict(X_test)
    calculateMetrics("Random Forest", y_test, predict)

    conf_matrix = confusion_matrix(y_test, predict)
    fig, axs = plt.subplots(1,2,figsize=(10, 3))
    ax = sns.heatmap(conf_matrix, xticklabels = class_labels, yticklabels = class_labels, annot = True, cmap="viridis" ,fmt ="g", ax=axs[0]);
    ax.set_ylim([0,len(class_labels)])
    axs[0].set_title("Random Forest Confusion matrix") 

    random_probs = [0 for i in range(len(y_test))]
    p_fpr, p_tpr, _ = roc_curve(y_test, random_probs, pos_label=1)
    plt.plot(p_fpr, p_tpr, linestyle='--', color='orange',label="True classes")
    ns_fpr, ns_tpr, _ = roc_curve(y_test, predict, pos_label=1)
    axs[1].plot(ns_fpr, ns_tpr, linestyle='--', label='Predicted Classes')
    axs[1].set_title("Random Forest ROC AUC Curve")
    axs[1].set_xlabel('False Positive Rate')
    axs[1].set_ylabel('True Positive rate')
    plt.show()

def getDistance(iot_x,iot_y,x1,y1):
    flag = False
    for i in range(len(iot_x)):
        dist = math.sqrt((iot_x[i] - x1)**2 + (iot_y[i] - y1)**2)
        if dist < 60:
            flag = True
            break
    return flag    
    
def createCloud(x, y, title,col):
    iot_x.append(x)
    iot_y.append(y)
    name = canvas.create_oval(x,y,x+40,y+40, fill=col)
    lbl = canvas.create_text(x+20,y-10,fill="darkblue",font="Times 7 italic bold",text=title)
    labels.append(lbl)
    iot.append(name)    

def setLocation(x1, y1, x2, y2, x3, y3):
    global cloud1_x, cloud1_y, cloud2_x, cloud2_y, cloud3_x, cloud3_y
    cloud1_x = x1
    cloud1_y = y1
    cloud2_x = x2
    cloud2_y = y2
    cloud3_x = x3
    cloud3_y = y3

def generateNetwork():
    text.delete('1.0', END)
    global cloud1_x, cloud1_y, cloud2_x, cloud2_y, cloud3_x, cloud3_y, running, canvas
    global iot, labels, iot_x, iot_y, num_nodes, tf1, nodes, cloud1, cloud2, cloud3
    iot = []
    iot_x = []
    iot_y = []
    labels = []
    nodes = []
    cloud1_x = 150
    cloud1_y = 450
    cloud2_x = 150
    cloud2_y = 250
    cloud3_x = 150
    cloud3_y = 50
    canvas.update()
    num_nodes = int(tf1.get().strip())
    createCloud(5, 300, "Monitor","green")
    createCloud(150, 450, "Cloud1","yellow")#450 to 650
    createCloud(150, 250, "Cloud2","yellow")#250 to 450
    createCloud(150, 50, "Cloud3","yellow")#50 to 250
    nodes.append([5, 300])
    nodes.append([150, 450])
    nodes.append([150, 250])
    nodes.append([150, 50])
    running = True
    for i in range(4,num_nodes):
        run = True
        while run == True:
            x = random.randint(250, 600)
            y = random.randint(50, 600)
            flag = getDistance(iot_x,iot_y,x,y)
            if flag == False:
                nodes.append([x, y])
                iot_x.append(x)
                iot_y.append(y)
                run = False
                name = canvas.create_oval(x,y,x+40,y+40, fill="red")
                lbl = canvas.create_text(x+20,y-10,fill="darkblue",font="Times 8 italic bold",text="N"+str(i))
                labels.append(lbl)
                iot.append(name)    

def startDataTransferSimulation(canvas,line1,line2,x1,y1,x2,y2,x3,y3,status):
    class SimulationThread(Thread):
        def __init__(self, canvas,line1,line2,x1,y1,x2,y2,x3,y3,status): 
            Thread.__init__(self) 
            self.canvas = canvas
            self.line1 = line1
            self.line2 = line2
            self.x1 = x1
            self.y1 = y1
            self.x2 = x2
            self.y2 = y2
            self.x3 = x3
            self.y3 = y3                      
             
        def run(self):
            time.sleep(1)
            for i in range(0,2):
                self.canvas.delete(self.line1)
                self.canvas.delete(self.line2)
                time.sleep(1)
                self.line1 = canvas.create_line(self.x1, self.y1,self.x2, self.y2,fill='black',width=3)
                self.line2 = canvas.create_line(self.x2, self.y2,self.x3, self.y3,fill='black',width=3)
                time.sleep(1)
            self.canvas.delete(self.line1)
            self.canvas.delete(self.line2)
            self.canvas.update()
            text.insert(END,status+"\n")
            text.update_idletasks()
    newthread = SimulationThread(canvas,line1,line2,x1,y1,x2,y2,x3,y3,status) 
    newthread.start()

def sendRequest(user, file_operation, protocol, size):
    class CloudThread(Thread):
        def __init__(self, user, file_operation, protocol, size): 
            Thread.__init__(self) 
            self.user = user
            self.file_operation = file_operation
            self.protocol = protocol
            self.size = size
            
        def run(self):
            ports = [5555, 6666, 7777]
            selected_cloud = ports[random.randint(0, len(ports)-1)]
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
            client.connect(('localhost', selected_cloud))
            features = []
            features.append("request")
            features.append(str(user))
            features.append(str(file_operation))
            features.append(str(size))
            features.append(str(protocol))
            features = pickle.dumps(features)
            client.send(features) #now sending encrypted file data to cloud
            data = client.recv(1000)#now receive response from cloud
            data = pickle.loads(data)
            data = data[0]                    

    cloud_access_thread = CloudThread(user, file_operation, protocol, size) 
    cloud_access_thread.start()

def predictActivity():
    global normal, threat
    protocols = ['ICMP', 'TCP', 'UDP']
    user_id = random.randint(4, 39)
    node_name = user_id
    if user_id < 10:
        user_id = 'user_00'+str(user_id)
    else:
        user_id = 'user_0'+str(user_id)
    protocol = protocols[random.randint(0, len(protocols)-1)]
    num_connection = random.randint(2, 10)
    connection_duration = random.randint(1, 109)
    num_file = random.randint(4, 14)
    login_frequency = random.randint(1, 7)
    session_duration = random.randint(5, 138)
    resource_usage = random.uniform(0.1051362572491053,0.798587460989513)
    data_size = random.randint(10,756)

    testData = [[user_id, num_connection, protocol, connection_duration, num_file, login_frequency, session_duration, resource_usage, data_size]]
    testData = pd.DataFrame(testData, columns=['user_id','num_connections','protocol','connection_duration','num_file_ops','login_frequency','session_duration',
                                               'resource_usage_cpu','data_accessed_size'])
    for i in range(len(label_encoder)):#label encoding from non-numeric to numeric
        le = label_encoder[i]
        testData[le[0]] = pd.Series(le[1].transform(testData[le[0]].astype(str)))#encode all str columns to numeric
    testData = testData.values    
    testData = scaler.transform(testData)#normalize test data
    predict = rf_cls.predict(testData)[0]#apply extension hybrid model to predict attack type
    if predict == 0:
        normal += 1
        status = str(node_name)+" performing Normal Activity"
    else:
        threat += 1
        status = str(node_name)+" performing Threat Activity"
    sendRequest(node_name, num_file, protocol, data_size)    
    return predict, node_name, status

def communication():
    text.delete('1.0', END)
    global iot_list, scaler, rf_cls, class_labels, run_counter, normal, threat
    normal = 0
    threat = 0
    for j in range(0, 30):
        ml_predict, node_name, status = predictActivity()
        temp = nodes[node_name]
        src_x = temp[0]
        src_y = temp[1]
        print(str(node_name)+" "+str(len(nodes))+" "+str(src_x)+" "+str(src_y))
        selected_cloud = 0
        distance1 = math.sqrt((cloud1_x - src_x)**2 + (cloud1_y - src_y)**2)
        distance2 = math.sqrt((cloud2_x - src_x)**2 + (cloud2_y - src_y)**2)
        distance3 = math.sqrt((cloud3_x - src_x)**2 + (cloud3_y - src_y)**2)
        id1 = 0
        if distance1 <= distance2 and distance1 <= distance3:
            selected_cloud = cloud1_y
            id1 = 1                
        elif distance2 <= distance1 and distance2 <= distance3:
            id1 = 2
            selected_cloud = cloud2_y
        else:
            id1 = 3
            selected_cloud = cloud3_y    
        line1 = canvas.create_line(iot_x[node_name]+20, iot_y[node_name]+20, 175, selected_cloud+20,fill='black',width=3)
        line2 = canvas.create_line(170, selected_cloud+20, 25, 320,fill='black',width=3)
        startDataTransferSimulation(canvas,line1,line2,(iot_x[node_name]+20),(iot_y[node_name]+20),175,selected_cloud+20,25, 320, status)
    option = 1    

def graph():
    global normal, threat
    data = [normal, threat]
    names = ['Normal Activities', 'Threat Activities']
    plt.figure(figsize=(6, 3))
    sns.barplot(x=names,y=data)
    plt.xlabel('Activity Type')
    plt.ylabel('Count')
    plt.title('Normal & Threat Activities Detected Graph')
    plt.show()

def close():
    global root
    root.destroy()

def Main():
    global root, tf1, text, canvas, iot_list
    root = tkinter.Tk()
    root.geometry("1300x1200")
    root.title("Threat Mitigation Framework for Distributed Cloud Frameworks")
    root.resizable(True,True)
    font1 = ('times', 12, 'bold')

    canvas = Canvas(root, width = 1150, height = 700)
    canvas.pack()

    l2 = Label(root, text='Number of Users:')
    l2.config(font=font1)
    l2.place(x=820,y=10)

    tf1 = Entry(root,width=10)
    tf1.config(font=font1)
    tf1.place(x=970,y=10)

    l1 = Label(root, text='Node ID:')
    l1.config(font=font1)
    l1.place(x=820,y=60)

    mid = []
    for i in range(4,100):
        mid.append(str(i))
    iot_list = ttk.Combobox(root,values=mid,postcommand=lambda: iot_list.configure(values=mid))
    iot_list.place(x=970,y=60)
    iot_list.current(0)
    iot_list.config(font=font1)

    generateButton = Button(root, text="Generate Cloud Users Network", command=generateNetwork)
    generateButton.place(x=820,y=110)
    generateButton.config(font=font1)
    
    initButton = Button(root, text="Run ML Algorithm", command=trainML)
    initButton.place(x=1060,y=110)
    initButton.config(font=font1)

    registrationButton = Button(root, text="Access Distributed Clouds as Simulation", command=communication)
    registrationButton.place(x=820,y=160)
    registrationButton.config(font=font1)

    communicationButton = Button(root, text="Activity Detected Graph", command=graph)
    communicationButton.place(x=820,y=210)
    communicationButton.config(font=font1)

    text=Text(root,height=19,width=50)
    scroll=Scrollbar(text)
    text.configure(yscrollcommand=scroll.set)
    text.place(x=780,y=260)    
    root.config(bg='cornflower blue')
    root.mainloop()
   
 
if __name__== '__main__' :
    Main ()
    
