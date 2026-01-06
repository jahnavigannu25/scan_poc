from paddleocr import PaddleOCR

ocr = PaddleOCR(
    use_angle_cls=True,
    lang="en"
)

def ocr_image(path):
    result = ocr.ocr(path)
    lines = []

    if not result:
        return ""

    for page in result:
        for line in page:
            if len(line) >= 2 and isinstance(line[1], (list, tuple)):
                text = line[1][0]
                if text:
                    lines.append(text)

    return "\n".join(lines)
