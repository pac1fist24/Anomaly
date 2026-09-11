from sys import argv
from os import rename, urandom

from machineid import id

from Crypto.Util.Padding import pad, unpad
from Crypto.Cipher import AES


class Anomaly:
    def __init__(self, input : str, output : str = ''):
        self.input = input
        self.__handle_names(input, output)

        self.key = self.__get_smbios_uuid().encode()

    def __handle_names(self, input : str, output : str) -> None:
        if not self.input.endswith('.anm'):
            if not output:
                self.output = self.input + '.anm'
            else:
                self.output = output
        else:
            if not output:
                self.output = self.input[:-4]
            else:
                self.output = output

    def __get_smbios_uuid(self) -> str:
        return id().replace('-', '')

    def __gen_iv(self) -> bytes:
        return urandom(16)

    def __decrypt(self, data : bytes) -> bytes:
        return AES.new(self.key, AES.MODE_CBC, self.iv).decrypt(data)

    def __encrypt(self, data : bytes) -> bytes:
        return AES.new(self.key, AES.MODE_CBC, self.iv).encrypt(data)


    def encrypt(self) -> int:
        try:
            with open(self.input, 'rb') as f:
                data = f.read()

            padded_data = pad(data, AES.block_size)
            self.iv = self.__gen_iv()
            crypted_data = self.iv + self.__encrypt(padded_data)

            with open(self.input, 'wb') as f:
                f.write(crypted_data)

            rename(self.input, self.output)

            return 0
        
        except Exception as e:
            print('Something went wrong during encryption')
            return 1

    def decrypt(self) -> int:
        try:
            with open(self.input, 'rb') as f:
                data = f.read()

            self.iv = data[:16]
            decrypted_data = self.__decrypt(data[16:])
            unpadded_data = unpad(decrypted_data, AES.block_size)

            with open(self.input, 'wb') as f:
                f.write(unpadded_data)
            rename(self.input, self.output)

            return 0
        
        except Exception as e:
            print('Something went wrong during decryption')
            return 1

def main():
    if len(argv) == 4:
        anomaly = Anomaly(argv[3])
    elif len(argv) == 6:
        anomaly = Anomaly(argv[3], argv[5])
    else:
        print('Usage: \n anomaly crypt/decrypt -if <input_file_name> -of <output_file_name>')
        return 1

    if argv[1] == 'crypt':
        if anomaly.encrypt():
            print('Encryption failed')
            return 1
            
    elif argv[1] == 'decrypt':
        if anomaly.decrypt():
            print('Decryption failed')
            return 1

    return 0

if __name__ == '__main__':
    main()