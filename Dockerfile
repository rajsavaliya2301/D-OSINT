FROM python:3.11-slim
WORKDIR /app

# Install Tor
RUN apt-get update && apt-get install -y tor curl && rm -rf /var/lib/apt/lists/*

# Copy files
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download NLTK data
RUN python -c "import nltk; nltk.download('stopwords', quiet=True)" || true

COPY . .

# Create data directories
RUN mkdir -p data/investigations data/watchlists data/actor_profiles data/alerts data/reports

# Copy default watchlist
COPY data/watchlists/default_watchlist.json data/watchlists/

EXPOSE 8501

# Start Tor and Streamlit
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh
CMD ["./entrypoint.sh"]
