from paddleocr import PaddleOCR

ocr = PaddleOCR(use_angle_cls=True, lang="en")

def ocr_image(path):
    result = ocr.ocr(path)
    text = []

    for page in result:
        for line in page:
            text.append(line[1][0])

    return "\n".join(text)
