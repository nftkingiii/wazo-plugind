FROM wazoplatform/wazo-plugind

COPY ./setup.py ./setup.cfg ./pyproject.toml /usr/src/wazo-plugind/
COPY ./bin /usr/src/wazo-plugind/bin
COPY ./wazo_plugind /usr/src/wazo-plugind/wazo_plugind
WORKDIR /usr/src/wazo-plugind

# Mounted volume won't have same owner than container
RUN echo "[safe]\ndirectory = *" > /etc/gitconfig

ENV PYTHONDONTWRITEBYTECODE='true'

RUN python3 -m pip install -e .
