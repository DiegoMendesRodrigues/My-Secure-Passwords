"""Common Portuguese and Spanish passwords and words.

zxcvbn knows English well but few words of the other languages of the
application. Words are listed roughly from the most to the least used in
passwords, because the position is taken as the number of guesses needed.
Unaccented spellings are added automatically.
"""

import unicodedata

_WORDS = """
senha contraseña clave acesso acceso mudar cambiar entrar teste prueba
amor brasil deus dios jesus familia família amigo amigos tequiero teamo
euteamo mimamor miamor princesa principe príncipe corazon corazón coração
coracao felicidade felicidad saudade carinho cariño bebe bebê bonita bonito
lindo linda querida querido meuamor gatinha gatinho gostosa

flamengo corinthians palmeiras santos vasco gremio grêmio cruzeiro
botafogo fluminense internacional atletico atlético futebol futbol fútbol
barcelona realmadrid boca river

gabriel lucas matheus mateus pedro joao joão jose josé maria ana carlos
paulo marcos rafael felipe daniel gustavo bruno eduardo guilherme rodrigo
antonio antônio francisco juan luis miguel alejandro javier sergio
fernando diego ricardo roberto juliana mariana fernanda beatriz camila
amanda leticia letícia larissa patricia patrícia aline bruna carolina
isabella sofia valentina lucia lucía carmen laura andrea paula

janeiro fevereiro março abril maio junho julho agosto setembro outubro
novembro dezembro enero febrero marzo mayo junio julio septiembre octubre
noviembre diciembre segunda terça quarta quinta sexta sabado sábado
domingo lunes martes miercoles miércoles jueves viernes

gato gata cachorro perro cavalo caballo leao leão leon león tigre
borboleta mariposa estrela estrella lua luna sol ceu céu cielo mar flor
rosa anjo angel ángel vida sonho sueño paz fogo fuego agua água terra
tierra casa carro coche escola escuela trabalho trabajo dinheiro dinero
computador computadora internet celular telefone teléfono mulher mujer
homem hombre menino menina niño niña filho filha hijo hija mae mãe pai
mama mamá papa papá irmao irmão hermano hermana vovo vovó abuela

azul verde vermelho rojo amarelo amarillo preto negro branco blanco roxo

musica música cerveja cerveza cafe café chocolate pizza praia playa
viagem viaje verao verão verano inverno invierno primavera outono

admin administrador usuario usuário sistema servidor empresa loja tienda
banco cartao cartão tarjeta seguro segredo secreto minhasenha
micontraseña senhasegura mudar123 senha123 clave123
"""


def _without_accents(word: str) -> str:
    """Return ``word`` with combining marks removed."""
    decomposed = unicodedata.normalize("NFKD", word)
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def common_words() -> list[str]:
    """Return the words in rank order, without repetitions."""
    words: dict[str, None] = {}
    for word in unicodedata.normalize("NFC", _WORDS).split():
        words[word] = None
        words[_without_accents(word)] = None
    return list(words)
