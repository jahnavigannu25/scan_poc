import logging

logging.basicConfig(
    filename="audit.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

def log(findings):
    for f in findings:
        logging.info(
            f"{f.get('type')} | {f.get('severity')} | {f.get('category')}"
        )
