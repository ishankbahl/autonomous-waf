# Gives the package page full web addresses in place of links inside this project (2026-12-27)
import pathlib
import re

from hatchling.metadata.plugin.interface import MetadataHookInterface

PROJECT = "ishankbahl/autonomous-waf"


def full_links(text, version):
    page, picture = f"https://github.com/{PROJECT}/blob/v{version}/", f"https://raw.githubusercontent.com/{PROJECT}/v{version}/"
    text = re.sub(r"(!\[[^\]]*\]\()(?!https?:|#)", rf"\g<1>{picture}", text)
    return re.sub(r"((?<!!)\[[^\]]*\]\()(?!https?:|#)", rf"\g<1>{page}", text)


class CustomMetadataHook(MetadataHookInterface):
    def update(self, metadata):
        root = pathlib.Path(self.root)
        version = re.search(r'__version__ = "([^"]+)"', (root / "awaf" / "__init__.py").read_text(encoding="utf-8")).group(1)
        text = (root / "README.md").read_text(encoding="utf-8")
        metadata["readme"] = {"content-type": "text/markdown", "text": full_links(text, version)}
