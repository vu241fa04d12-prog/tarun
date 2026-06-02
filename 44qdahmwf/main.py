from flask import Flask,jsonify,request,g
from pymongo import MongoClient
from bcrypt import hashpw, gensalt,checkpw
import jwt
import time
from functools import wraps

app=Flask(__name__)
client=MongoClient('mongodb+srv://vu241fa04d12_db_user:tarun120143@cluster0.l4yzkgo.mongodb.net/?appName=Cluster0')
db=client["jwt-CRT"]
user_collection=db["users"]

app.config["SECRET_KEY"]="jashu"

# Authentication decorator
def require_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid authorization header"}), 401
        
        token = auth_header.split(" ")[1]
        
        claims = jwt.decode(token,app.config["SECRET_KEY"],algorithms="HS256")
        g.user_claims = claims
        return f(*args, **kwargs)

    return decorated_function


@app.route('/signup',methods=['POST'])
def signup():
    data=request.get_json();
    hashed_password = hashpw(data.get("password").encode('utf-8'), gensalt())
    new_user={
        "name":data.get("name"),
        "email":data.get("email"),
        "password":hashed_password
    }
    user_collection.insert_one(new_user)
    return "Users Inserted Succesfully"

@app.route('/login',methods=["POST"])
def login():
    data=request.get_json()
    email=data.get("email")
    password=data.get("password")
    user=user_collection.find_one({"email":email})
    if not user:
        return jsonify({"message":"Invalid user"})
    matched_pass=checkpw(password.encode('utf-8'),user["password"])
    if not matched_pass:
        return jsonify({"message":"invalid password"})
    payload={
        "name":user["name"],
        "email":email,
        "role":"user",
        "exp":int(time.time())+360000
    }
    token=jwt.encode(
        payload,
        app.config["SECRET_KEY"],
        algorithm="HS256"
    )
    return jsonify({
        "message":"login successfull",
        "token":token
    })


@app.route('/')
def home():
    return "Hello"

@app.route('/profile')
@require_auth
def profile():
    name=g.user_claims.get("name")
    return jsonify({"message":"Welcome to profile","name":name})

    return "Welcome to profile"

@app.route('/chat')
@require_auth
def chat():
    return "Welcome to chat"

if __name__=="__main__":
    app.run(debug=True)