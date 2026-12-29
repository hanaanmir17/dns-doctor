"""Development entrypoint. In production, run with gunicorn (see Dockerfile):
    gunicorn -b 0.0.0.0:5000 run:app
"""

from app import create_app

app = create_app()

if __name__ == "__main__":
    # Listens on every network interface, so the debugger stays off unless
    # FLASK_DEBUG=1 is set: it lets anyone who can reach it run code.
    app.run(host="0.0.0.0", port=5000)
