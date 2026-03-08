import asyncio
import websockets

async def dashboard():
    async with websockets.connect("ws://localhost:8000/ws/live") as ws:
        print("Waiting for live logs...")
        while True:
            msg = await ws.recv()
            print(f"Update: {msg}")

asyncio.run(dashboard())