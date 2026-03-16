from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware # 1. Import CORS
import jwt
import os

app = FastAPI()

# 2. Add the CORS Middleware to trust your frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173", # Local SvelteKit
        "https://ananacare-auth.vercel.app" # Production SvelteKit
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ... (keep the rest of your code exactly the same below this) ...
SECRET_KEY = os.getenv("BETTER_AUTH_SECRET", "my-super-secret-random-string-for-now")# ...

# We use HTTPBearer to extract the "Bearer <token>" from the request headers
security = HTTPBearer()

def verify_jwt(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """
    This function intercepts the request, grabs the token, and verifies it.
    """
    token = credentials.credentials
    
    # 1. Print the token to the terminal so we can see what SvelteKit is sending
    print(f"\n--- INCOMING TOKEN ---")
    print(token)
    print(f"----------------------\n")
    
    try:
        # Decode the token using the same secret Better Auth used to sign it
        # Better Auth defaults to the HS256 algorithm for its JWTs
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        
        # If it succeeds, return the payload (which contains user ID, email, role, etc.)
        return payload
        
    except jwt.ExpiredSignatureError:
        print("❌ REJECTION REASON: Token expired")
        raise HTTPException(status_code=401, detail="Token has expired")
        
    except jwt.InvalidTokenError as e:
        # 2. Print the EXACT reason pyjwt rejected it
        print(f"❌ REJECTION REASON: {str(e)}") 
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")
        
    except Exception as e:
        print(f"❌ REJECTION REASON: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

# --- Example Endpoints ---

@app.get("/")
def public_route():
    return {"message": "Anyone can see this. No login required."}

@app.get("/api/protected-data")
def protected_route(user_data: dict = Depends(verify_jwt)):
    """
    Because of 'Depends(verify_jwt)', FastAPI will block anyone 
    who doesn't have a valid Better Auth token.
    """
    # You can now access the user's role from the token payload!
    # Remember the 'role: "user"' we set up in SvelteKit? It's right here.
    
    return {
        "message": "Success! You are authorized.",
        "user_info": user_data 
    }
    
@app.get("/api/admin-only")
def admin_route(user_data: dict = Depends(verify_jwt)):
    """
    Example of Role-Based Authorization
    """
    # Check the role that we embedded in the JWT earlier
    if user_data.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admins only!")
        
    return {"message": "Welcome to the admin dashboard data."}