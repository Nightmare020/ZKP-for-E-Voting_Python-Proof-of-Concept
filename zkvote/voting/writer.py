from pathlib import Path
import json
file_path = str(Path.home() / "vote_recepticle.json")
def writer_update(name:str, filename: str=file_path):
    try:
        temp={}
        with open(filename,"r", encoding="utf-8") as f:
            temp=json.load(f)
        if name in temp:
            temp[name]+=1
        else:
            temp[name]=1
        with open(filename,"w", encoding="utf-8") as f:
            json.dump(temp, f, indent=5)
        
    except FileNotFoundError:
        with open(filename,"w",encoding="utf-8") as f:
            json.dump({name:1},f,indent=5)

def read_vote_tally(filename: str=file_path) -> str:
    with open(filename,"r", encoding="utf-8") as f:
                temp=json.load(f)
    print(temp)
    return (temp)

