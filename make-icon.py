import asyncio, sys
from pathlib import Path
from PIL import Image
from playwright.async_api import async_playwright
here = Path(__file__).parent
async def main():
    svg = (here / "app/data/logo.svg").read_text()
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome")
        page = await b.new_page(viewport={"width": 256, "height": 256})
        await page.set_content("<style>body{margin:0}svg{width:256px;height:256px;display:block;}</style>" + svg[svg.index("<svg"):])
        await page.screenshot(path=str(here / "launcher/icon.png"), omit_background=True)
        await b.close()
asyncio.run(main())
Image.open(here / "launcher/icon.png").convert("RGBA").save(here / "launcher/icon.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
