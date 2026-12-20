# Node 24: an agent whose key is ML-DSA-65 is verified through WebCrypto, which has it from Node 24.7.
FROM node:24-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --ignore-scripts --no-audit --no-fund
COPY services ./services
RUN mkdir /data && chown node /data
USER node
ENV PORT=4170 RELAY_DATA_DIR=/data RELAY_PEOPLE_FILE=/config/people.json PERSON_SERVER=https://person.zkp.au ASSISTANT_PROVIDER=https://agents.zkp.au
CMD ["node", "services/server.js"]
