"""AMASA Flask entry point.

Run:  python app.py            (http://127.0.0.1:5000)
Env:  AMASA_DATA_DIR  job store directory (default ./data/jobs)
      AMASA_API_TOKEN optional token required for writes/report downloads
      PORT            listen port (default 5000)
"""
import os

from amasa.system_requirements import startup_warning
from amasa.web import create_app

app = create_app()

if __name__ == "__main__":
    warning = startup_warning()
    if warning:
        print(warning)
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "5000")),
            debug=os.environ.get("FLASK_DEBUG") == "1")
