import pandas as pd
from datetime import timedelta
import matplotlib.pyplot as plt
import seaborn as sns

EVENT_PROCESS_CREATE = 1
EVENT_NETWORK_CONNECT = 3
EVENT_LOGIN_SUCCESS = 4624
EVENT_LOGIN_FAILURE = 4625
EVENT_LOGOUT = 4634

TIMEFRAME_MINUTES = 5  # Short timeframe for brute force
SHORT_SESSION_MINUTES = 10  # Short session threshold
RARE_IP_THRESHOLD = 5  # IPs with < this count are rare
MULTIPLE_CONN_THRESHOLD = 3  # Multiple connections to rare IP

def detect_brute_force(df):
    suspicious = []
    login_df = df[df['EventID'].isin([EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS])].copy()
    for user in login_df['User'].unique():
        user_df = login_df[login_df['User'] == user].sort_values('Timestamp')
        for idx, row in user_df[user_df['EventID'] == EVENT_LOGIN_SUCCESS].iterrows():
            start_time = row['Timestamp'] - timedelta(minutes=TIMEFRAME_MINUTES)
            failures = user_df[(user_df['Timestamp'] >= start_time) & 
                               (user_df['Timestamp'] < row['Timestamp']) & 
                               (user_df['EventID'] == EVENT_LOGIN_FAILURE)]
            if len(failures) >= 4:
                suspicious.append({'User': user, 'SuccessTime': row['Timestamp'], 'Failures': len(failures)})
    return pd.DataFrame(suspicious)

def detect_susp_process(df):
    proc_df = df[df['EventID'] == EVENT_PROCESS_CREATE]
    susp = proc_df[
        (proc_df['Image'].str.contains('powershell', case=False) & 
         proc_df['CommandLine'].str.contains('-EncodedCommand', case=False)) |
        proc_df['Image'].str.contains('mimikatz.exe', case=False)
    ]
    return susp[['Timestamp', 'User', 'Image', 'CommandLine']]

def detect_rare_ip_connections(df):
    net_df = df[df['EventID'] == EVENT_NETWORK_CONNECT]
    ip_freq = net_df['DestinationIp'].value_counts()
    rare_ips = ip_freq[ip_freq < RARE_IP_THRESHOLD].index
    user_ip_counts = net_df.groupby(['User', 'DestinationIp']).size().reset_index(name='Count')
    susp = user_ip_counts[(user_ip_counts['DestinationIp'].isin(rare_ips)) & 
                          (user_ip_counts['Count'] > MULTIPLE_CONN_THRESHOLD)]
    return susp

def detect_short_sessions(df):
    suspicious = []
    session_df = df[df['EventID'].isin([EVENT_LOGIN_SUCCESS, EVENT_LOGOUT])].copy()
    for user in session_df['User'].unique():
        user_df = session_df[session_df['User'] == user].sort_values('Timestamp')
        logins = user_df[user_df['EventID'] == EVENT_LOGIN_SUCCESS]
        logouts = user_df[user_df['EventID'] == EVENT_LOGOUT]
        for logout_idx, logout_row in logouts.iterrows():
            prev_logins = logins[logins['Timestamp'] < logout_row['Timestamp']]
            if not prev_logins.empty:
                last_login = prev_logins.iloc[-1]
                duration = (logout_row['Timestamp'] - last_login['Timestamp']).total_seconds() / 60
                if duration < SHORT_SESSION_MINUTES:
                    suspicious.append({'User': user, 'LoginTime': last_login['Timestamp'], 
                                       'LogoutTime': logout_row['Timestamp'], 'DurationMin': duration})
    return pd.DataFrame(suspicious)

if __name__ == "__main__":
    df = pd.read_csv(r'C:\Users\HP\Downloads\sysmon.csv')
    df['Timestamp'] = pd.to_datetime(df['Timestamp'], format='%m/%d/%Y %H:%M')
    df = df.sort_values(['User', 'Timestamp'])

    print("Brute Force Attempts:",detect_brute_force(df))
    print("\nSuspicious Processes:",detect_susp_process(df))
    print("\nRare IP Connections:",detect_rare_ip_connections(df))
    print("\nShort Sessions:",detect_short_sessions(df))
    
    plt.figure(figsize=(8, 6))
    event_type_counts = df['EventType'].value_counts()
    sns.barplot(x=event_type_counts.index, y=event_type_counts.values, palette='Blues')
    plt.title('Event Type Frequency')
    plt.xlabel('Event Type')
    plt.ylabel('Number of Events')
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.show()
    
    df['Hour'] = df['Timestamp'].dt.floor('H')
    events_by_hour = df.groupby('Hour').size().reset_index(name='Count')
    plt.figure(figsize=(10, 6))
    sns.lineplot(x='Hour', y='Count', data=events_by_hour, marker='o', color='purple')
    plt.title('Events Over Time (by Hour)')
    plt.xlabel('Time')
    plt.ylabel('Number of Events')
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.show()

